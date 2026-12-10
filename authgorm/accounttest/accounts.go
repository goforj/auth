// Package accounttest checks Project-owned account adapters against authgorm's transaction and mutation contracts.
// It runs only when called by a Project test and never creates, migrates, or drops a schema.
package accounttest

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/oauth"
	"gorm.io/gorm"
)

// Seed specifies account state that the Project's test fixture must persist before returning.
type Seed struct {
	Active      bool
	Failures    int
	LockedUntil *time.Time
}

// Snapshot exposes only fields whose mutation belongs to the account adapter contract.
// Null timestamps use time.Time's zero value; Credential remains private test data.
type Snapshot struct {
	Credential  auth.Credential
	Email       string
	VerifiedAt  time.Time
	LastLoginAt time.Time
	LastSeenAt  time.Time
}

// Fixture supplies a fresh disposable account and its real operation-specific bindings.
// Read and AssertDomain must use the supplied handle, including active transactions.
// AssertDomain checks the Project's own typed fields and admission records without reflection.
type Fixture struct {
	DB               *gorm.DB
	ID               int64
	Login            string
	Email            string
	Local            func(*gorm.DB) authgorm.LocalAccounts
	Grants           func(*gorm.DB) authgorm.GrantAccounts
	OAuth            func(*gorm.DB) authgorm.OAuthAccounts
	Read             func(context.Context, *gorm.DB, int64) (Snapshot, error)
	AssertDomain     func(*testing.T, *gorm.DB, int64)
	AllowOAuthCreate bool
}

// Factory creates isolated test data using Project-owned test setup and registers its cleanup on t.
// Tests run serially; the helper does not choose a connection or infer a safe database to erase.
type Factory func(t *testing.T, seed Seed) Fixture

// Check runs all account adapter contracts against the Project's fresh-fixture factory.
func Check(t *testing.T, fresh Factory) {
	t.Helper()
	t.Run("local", func(t *testing.T) { CheckLocal(t, fresh) })
	t.Run("grants", func(t *testing.T) { CheckGrants(t, fresh) })
	t.Run("oauth", func(t *testing.T) { CheckOAuth(t, fresh) })
}

// CheckLocal checks lookup outcomes, current eligibility, targeted mutations, and transaction rollback.
func CheckLocal(t *testing.T, fresh Factory) {
	t.Helper()
	t.Run("lookup and guarded login", func(t *testing.T) {
		f := fresh(t, Seed{Active: true})
		ctx, now := context.Background(), time.Now().UTC().Truncate(time.Second)
		before := read(t, f, f.DB)
		for _, login := range []string{strings.ToLower(f.Login), strings.ToLower(f.Email)} {
			got, err := f.Local(f.DB).ByLogin(ctx, login)
			if err != nil || got.ID != f.ID || got.PasswordHash != before.Credential.PasswordHash || !got.Active {
				t.Fatalf("credential lookup did not preserve the seeded account: %v", err)
			}
		}
		if _, err := f.Local(f.DB).ByLogin(ctx, "missing-contract-account"); !errors.Is(err, auth.ErrAccountNotFound) {
			t.Fatalf("missing local account outcome: %v", err)
		}
		stale := before.Credential
		stale.PasswordHash = "stale-contract-credential"
		if matched, err := f.Local(f.DB).CompleteLogin(ctx, stale, now); err != nil || matched {
			t.Fatalf("stale credential completed login: %v", err)
		}
		mustSame(t, before, read(t, f, f.DB))
		if err := f.DB.Transaction(func(tx *gorm.DB) error {
			matched, err := f.Local(tx).CompleteLogin(ctx, before.Credential, now)
			if err != nil {
				return err
			}
			if !matched {
				t.Fatal("current credential failed login guard")
			}
			if !read(t, f, tx).LastLoginAt.Equal(now) {
				t.Fatal("login timestamp was not visible in its transaction")
			}
			f.AssertDomain(t, tx, f.ID)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
	for _, state := range []string{"inactive", "locked"} {
		t.Run(state, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			seed := Seed{Active: state != "inactive", Failures: 1}
			if state == "locked" {
				until := now.Add(time.Hour)
				seed.LockedUntil = &until
			}
			f := fresh(t, seed)
			before := read(t, f, f.DB)
			if err := f.DB.Transaction(func(tx *gorm.DB) error {
				matched, err := f.Local(tx).CompleteLogin(context.Background(), before.Credential, now)
				if err != nil {
					return err
				}
				if matched {
					t.Fatal("ineligible account completed login")
				}
				_, err = f.Local(tx).RecordFailure(context.Background(), f.ID, auth.LoginPolicy{LockoutAttempts: 2, LockoutDuration: time.Hour}, now)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			mustSame(t, before, read(t, f, f.DB))
			f.AssertDomain(t, f.DB, f.ID)
		})
	}
	t.Run("failure count and rollback", func(t *testing.T) {
		f := fresh(t, Seed{Active: true})
		ctx, now := context.Background(), time.Now().UTC().Truncate(time.Second)
		policy := auth.LoginPolicy{LockoutAttempts: 2, LockoutDuration: time.Hour}
		for i := 0; i < 2; i++ {
			if err := f.DB.Transaction(func(tx *gorm.DB) error {
				locked, err := f.Local(tx).RecordFailure(ctx, f.ID, policy, now)
				if locked != (i == 1) {
					t.Fatal("failure count did not reach the configured lockout")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		before := read(t, f, f.DB)
		if before.Credential.LockedUntil == nil || !before.Credential.LockedUntil.Equal(now.Add(time.Hour)) {
			t.Fatal("lockout deadline was not persisted")
		}
		f.AssertDomain(t, f.DB, f.ID)
		rollback(t, f, func(tx *gorm.DB) error {
			_, err := f.Local(tx).RecordFailure(ctx, f.ID, policy, now.Add(2*time.Hour))
			return err
		})
		mustSame(t, before, read(t, f, f.DB))
	})
}

// CheckGrants checks transaction-bound password, recovery address, and exact-address verification writes.
func CheckGrants(t *testing.T, fresh Factory) {
	t.Helper()
	t.Run("targeted recovery writes and rollback", func(t *testing.T) {
		ctx, now := context.Background(), time.Now().UTC().Truncate(time.Second)
		until := now.Add(time.Hour)
		f := fresh(t, Seed{Active: true, Failures: 1, LockedUntil: &until})
		before := read(t, f, f.DB)
		if got, err := f.Grants(f.DB).ByLogin(ctx, strings.ToLower(f.Login)); err != nil || got.ID != f.ID || got.PasswordHash != before.Credential.PasswordHash {
			t.Fatalf("grant lookup lost account binding: %v", err)
		}
		change := func(tx *gorm.DB) error {
			accounts := f.Grants(tx)
			row, err := accounts.Lock(ctx, f.ID)
			if err != nil {
				return err
			}
			if row.ID != f.ID || row.Email != f.Email {
				t.Fatal("grant lock returned a different account")
			}
			if err := accounts.SetPassword(ctx, f.ID, "replacement-contract-hash", now); err != nil {
				return err
			}
			if err := accounts.SetEmail(ctx, f.ID, "replacement-contract@example.test", now); err != nil {
				return err
			}
			if err := accounts.VerifyEmail(ctx, f.ID, f.Email, now); err != nil {
				return err
			}
			if !read(t, f, tx).VerifiedAt.IsZero() {
				t.Fatal("verification accepted the previous address")
			}
			if err := accounts.VerifyEmail(ctx, f.ID, "replacement-contract@example.test", now); err != nil {
				return err
			}
			after := read(t, f, tx)
			if after.Credential.PasswordHash != "replacement-contract-hash" || after.Email != "replacement-contract@example.test" || !after.VerifiedAt.Equal(now) || after.Credential.FailedLoginAttempts != 0 || after.Credential.LockedUntil != nil {
				t.Fatal("targeted recovery fields were not visible within the transaction")
			}
			f.AssertDomain(t, tx, f.ID)
			return nil
		}
		rollback(t, f, change)
		mustSame(t, before, read(t, f, f.DB))
		if err := f.DB.Transaction(change); err != nil {
			t.Fatal(err)
		}
		f.AssertDomain(t, f.DB, f.ID)
	})
}

// CheckOAuth checks account binding, conditional verification, activity writes, admission policy, and rollback.
func CheckOAuth(t *testing.T, fresh Factory) {
	t.Helper()
	t.Run("targeted provider writes and rollback", func(t *testing.T) {
		f := fresh(t, Seed{Active: true})
		ctx, now := context.Background(), time.Now().UTC().Truncate(time.Second)
		before := read(t, f, f.DB)
		if got, err := f.OAuth(f.DB).ByEmail(ctx, f.Email); err != nil || got.ID != f.ID {
			t.Fatalf("provider collision lookup lost account binding: %v", err)
		}
		change := func(tx *gorm.DB) error {
			accounts := f.OAuth(tx)
			row, err := accounts.Lock(ctx, f.ID)
			if err != nil {
				return err
			}
			if row.ID != f.ID || row.Email != f.Email || !row.Active || !row.HasLocalPassword {
				t.Fatal("provider account eligibility mapping differs from the local credential")
			}
			if err := accounts.VerifyEmail(ctx, f.ID, "different-contract@example.test", now); err != nil {
				return err
			}
			if !read(t, f, tx).VerifiedAt.IsZero() {
				t.Fatal("provider verification accepted another address")
			}
			if err := accounts.VerifyEmail(ctx, f.ID, f.Email, now); err != nil {
				return err
			}
			if err := accounts.RecordLogin(ctx, f.ID, now); err != nil {
				return err
			}
			after := read(t, f, tx)
			if !after.VerifiedAt.Equal(now) || !after.LastLoginAt.Equal(now) || after.Credential.PasswordHash != before.Credential.PasswordHash {
				t.Fatal("provider mutation lost its targeted write contract")
			}
			f.AssertDomain(t, tx, f.ID)
			return nil
		}
		rollback(t, f, change)
		mustSame(t, before, read(t, f, f.DB))
		if err := f.DB.Transaction(change); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("provisioning participates in rollback", func(t *testing.T) {
		f := fresh(t, Seed{Active: true})
		ctx := context.Background()
		identity := oauth.Identity{Provider: "contract", Subject: "new-account", Username: "contract-created", Email: "contract-created@example.test", EmailVerified: true}
		rollback(t, f, func(tx *gorm.DB) error {
			row, err := f.OAuth(tx).Create(ctx, identity, time.Now().UTC().Truncate(time.Second))
			if !f.AllowOAuthCreate {
				if err == nil {
					t.Fatal("closed Project admission accepted provider signup")
				}
				return nil
			}
			if err != nil {
				return err
			}
			if row.ID <= 0 || !row.Active || row.HasLocalPassword || row.Email != identity.Email {
				t.Fatal("provider creation did not return its persisted account")
			}
			locked, err := f.OAuth(tx).Lock(ctx, row.ID)
			if err != nil {
				return err
			}
			if locked.ID != row.ID {
				t.Fatal("created account was not visible in its transaction")
			}
			f.AssertDomain(t, tx, row.ID)
			return nil
		})
		if _, err := f.OAuth(f.DB).ByEmail(ctx, identity.Email); !errors.Is(err, gorm.ErrRecordNotFound) && !errors.Is(err, auth.ErrAccountNotFound) {
			t.Fatalf("rolled-back provision left an account or hid a storage failure: %v", err)
		}
	})
}

// read keeps Project schema mapping in the fixture and avoids exposing credentials in diagnostics.
func read(t *testing.T, f Fixture, db *gorm.DB) Snapshot {
	t.Helper()
	row, err := f.Read(context.Background(), db, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	return row
}

// mustSame checks transaction rollback using explicit auth fields rather than Project-model reflection.
func mustSame(t *testing.T, before, after Snapshot) {
	t.Helper()
	a, b := before.Credential, after.Credential
	if a.ID != b.ID || a.Username != b.Username || a.PasswordHash != b.PasswordHash || a.Active != b.Active || a.FailedLoginAttempts != b.FailedLoginAttempts || !sameTime(a.LockedUntil, b.LockedUntil) || before.Email != after.Email || !before.VerifiedAt.Equal(after.VerifiedAt) || !before.LastLoginAt.Equal(after.LastLoginAt) || !before.LastSeenAt.Equal(after.LastSeenAt) {
		t.Fatal("adapter wrote outside the supplied transaction or changed fields during denial")
	}
}

// sameTime compares nullable lockout instants without treating driver location objects as domain state.
func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

// rollback verifies that the adapter retains its transaction for both writes and reads.
func rollback(t *testing.T, f Fixture, mutate func(*gorm.DB) error) {
	t.Helper()
	sentinel := errors.New("account contract rollback")
	err := f.DB.Transaction(func(tx *gorm.DB) error {
		if err := mutate(tx); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("transaction contract failed: %v", err)
	}
	f.AssertDomain(t, f.DB, f.ID)
}

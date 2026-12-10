package authgorm_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// failingGrantAccounts injects account lookup failures without replacing transaction behavior.
type failingGrantAccounts struct {
	authgorm.GrantAccounts
	lookup error
	lock   error
}

// ByLogin preserves ordinary bindings unless the Project lookup fails.
func (accounts failingGrantAccounts) ByLogin(ctx context.Context, login string) (authgorm.GrantAccount, error) {
	if accounts.lookup != nil {
		return authgorm.GrantAccount{}, accounts.lookup
	}
	return accounts.GrantAccounts.ByLogin(ctx, login)
}

// Lock models a deleted account or unavailable Project account store after initial lookup.
func (accounts failingGrantAccounts) Lock(ctx context.Context, id int64) (authgorm.GrantAccount, error) {
	if accounts.lock != nil {
		return authgorm.GrantAccount{}, accounts.lock
	}
	return accounts.GrantAccounts.Lock(ctx, id)
}

// TestGrantMissingAccountErrors accepts portable and legacy missing-account sentinels without hiding storage errors.
func TestGrantMissingAccountErrors(t *testing.T) {
	for _, missing := range []error{auth.ErrAccountNotFound, gorm.ErrRecordNotFound} {
		t.Run(missing.Error(), func(t *testing.T) {
			db, seeded := newGrantFixture(t)
			ctx := context.Background()
			reset, err := seeded.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
			if err != nil {
				t.Fatal(err)
			}
			verification, err := seeded.RequestEmailVerification(ctx, 1, auth.GrantClient{})
			if err != nil {
				t.Fatal(err)
			}
			wrapped := fmt.Errorf("Project lookup: %w", missing)
			bind := func(tx *gorm.DB) authgorm.GrantAccounts {
				return failingGrantAccounts{GrantAccounts: authgorm.DefaultGrantAccounts(tx), lock: wrapped}
			}
			service := authgorm.NewGrants(func() (*gorm.DB, error) { return db, nil }, bind, auth.PasswordPolicy{MinLength: 8}, grantDelivery{}, authgorm.GrantOptions{ExposeTokens: true})
			for _, request := range []func() (auth.GrantRequestResult, error){
				func() (auth.GrantRequestResult, error) {
					return service.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
				},
				func() (auth.GrantRequestResult, error) {
					return service.RequestEmailVerification(ctx, 1, auth.GrantClient{})
				},
			} {
				result, err := request()
				if err != nil || result.Token != "" || result.DeliveryError != nil {
					t.Fatalf("missing account request: %+v %v", result, err)
				}
			}
			for _, change := range []func() error{
				func() error { return service.ResetPassword(ctx, reset.Token, "replacement-password") },
				func() error { return service.ReplacePassword(ctx, 1, "replacement-password") },
				func() error {
					return service.ChangePassword(ctx, 1, "session", "original-password", "replacement-password")
				},
				func() error { return service.VerifyEmail(ctx, verification.Token) },
				func() error { return service.ChangeEmail(ctx, 1, "new@example.com") },
			} {
				if err := change(); !errors.Is(err, auth.ErrInvalidGrant) {
					t.Fatalf("missing account mutation: %v", err)
				}
			}
			lookup := authgorm.NewGrants(func() (*gorm.DB, error) { return db, nil }, func(tx *gorm.DB) authgorm.GrantAccounts {
				return failingGrantAccounts{GrantAccounts: authgorm.DefaultGrantAccounts(tx), lookup: wrapped}
			}, auth.PasswordPolicy{}, grantDelivery{}, authgorm.GrantOptions{})
			if result, err := lookup.RequestPasswordReset(ctx, "alice", auth.GrantClient{}); err != nil || result.Token != "" {
				t.Fatalf("missing login: %+v %v", result, err)
			}
		})
	}
}

// TestGrantEmailFailureRollback proves each failed targeted write rolls back both security state and Project writes.
func TestGrantEmailFailureRollback(t *testing.T) {
	for _, target := range []string{"users", "auth_password_resets", "auth_email_verifications"} {
		t.Run(target, func(t *testing.T) {
			db, service := newGrantFixture(t)
			ctx := context.Background()
			reset, err := service.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
			if err != nil {
				t.Fatal(err)
			}
			verification, err := service.RequestEmailVerification(ctx, 1, auth.GrantClient{})
			if err != nil {
				t.Fatal(err)
			}
			verified := time.Now().UTC().Add(-time.Hour)
			if err := db.Table("users").Where("id = 1").UpdateColumn("email_verified_at", verified).Error; err != nil {
				t.Fatal(err)
			}
			failure := errors.New("targeted update unavailable")
			if err := db.Callback().Update().Before("gorm:update").Register("test:email-failure", func(tx *gorm.DB) {
				if tx.Statement.Table != target {
					return
				}
				changes, ok := tx.Statement.Dest.(map[string]any)
				if target != "users" || (ok && changes["email"] != nil) {
					tx.AddError(failure)
				}
			}); err != nil {
				t.Fatal(err)
			}
			err = db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Table("users").Where("id = 1").UpdateColumn("project_field", "changed").Error; err != nil {
					return err
				}
				return service.ChangeEmailTx(ctx, tx, 1, "new@example.com")
			})
			if !errors.Is(err, failure) {
				t.Fatalf("write failure: %v", err)
			}
			if err := db.Callback().Update().Remove("test:email-failure"); err != nil {
				t.Fatal(err)
			}
			var row struct {
				Email           string
				EmailVerifiedAt *time.Time
				ProjectField    string
			}
			if err := db.Table("users").Where("id = 1").Take(&row).Error; err != nil {
				t.Fatal(err)
			}
			if row.Email != "alice@example.com" || row.EmailVerifiedAt == nil || !row.EmailVerifiedAt.Equal(verified) || row.ProjectField != "preserved" {
				t.Fatalf("partial account commit: %+v", row)
			}
			for _, table := range []string{"auth_password_resets", "auth_email_verifications"} {
				var count int64
				if err := db.Table(table).Where("user_id = 1 AND used_at IS NULL").Count(&count).Error; err != nil || count != 1 {
					t.Fatalf("partial %s invalidation: %d %v", table, count, err)
				}
			}
			if err := service.VerifyEmail(ctx, verification.Token); err != nil {
				t.Fatalf("verification consumed by failed change: %v", err)
			}
			if err := service.ResetPassword(ctx, reset.Token, "replacement-password"); err != nil {
				t.Fatalf("reset consumed by failed change: %v", err)
			}
		})
	}
}

// TestGrantPasswordWriteRollback proves failed credential or grant writes cannot consume recovery authority.
func TestGrantPasswordWriteRollback(t *testing.T) {
	for _, target := range []string{"users", "auth_password_resets"} {
		t.Run(target, func(t *testing.T) {
			db, service := newGrantFixture(t)
			ctx := context.Background()
			reset, err := service.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
			if err != nil {
				t.Fatal(err)
			}
			failure := errors.New("credential transition unavailable")
			if err := db.Callback().Update().Before("gorm:update").Register("test:password-failure", func(tx *gorm.DB) {
				changes, ok := tx.Statement.Dest.(map[string]any)
				if tx.Statement.Table == target && (target != "users" || (ok && changes["password_hash"] != nil)) {
					tx.AddError(failure)
				}
			}); err != nil {
				t.Fatal(err)
			}
			if err := service.ReplacePassword(ctx, 1, "replacement-password"); !errors.Is(err, failure) {
				t.Fatalf("replacement failure: %v", err)
			}
			if err := db.Callback().Update().Remove("test:password-failure"); err != nil {
				t.Fatal(err)
			}
			var row struct{ PasswordHash string }
			if err := db.Table("users").Where("id = 1").Take(&row).Error; err != nil {
				t.Fatal(err)
			}
			if bcrypt.CompareHashAndPassword([]byte(row.PasswordHash), []byte("original-password")) != nil {
				t.Fatal("failed replacement changed credential")
			}
			if err := service.ResetPassword(ctx, reset.Token, "replacement-password"); err != nil {
				t.Fatalf("failed replacement consumed reset: %v", err)
			}
		})
	}
}

// TestGrantInfrastructureErrors keeps unavailable storage distinct from expected recovery denials.
func TestGrantInfrastructureErrors(t *testing.T) {
	db, seeded := newGrantFixture(t)
	ctx := context.Background()
	reset, err := seeded.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
	if err != nil {
		t.Fatal(err)
	}
	verification, err := seeded.RequestEmailVerification(ctx, 1, auth.GrantClient{})
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("Project storage unavailable")
	operations := map[string]func(*authgorm.Grants) error{
		"request-reset": func(service *authgorm.Grants) error {
			_, err := service.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
			return err
		},
		"request-verification": func(service *authgorm.Grants) error {
			_, err := service.RequestEmailVerification(ctx, 1, auth.GrantClient{})
			return err
		},
		"reset": func(service *authgorm.Grants) error {
			return service.ResetPassword(ctx, reset.Token, "replacement-password")
		},
		"replace": func(service *authgorm.Grants) error { return service.ReplacePassword(ctx, 1, "replacement-password") },
		"change-password": func(service *authgorm.Grants) error {
			return service.ChangePassword(ctx, 1, "session", "original-password", "replacement-password")
		},
		"verify":       func(service *authgorm.Grants) error { return service.VerifyEmail(ctx, verification.Token) },
		"change-email": func(service *authgorm.Grants) error { return service.ChangeEmail(ctx, 1, "new@example.com") },
	}
	for _, stage := range []string{"open", "lock"} {
		t.Run(stage, func(t *testing.T) {
			open := func() (*gorm.DB, error) {
				if stage == "open" {
					return nil, failure
				}
				return db, nil
			}
			bind := func(tx *gorm.DB) authgorm.GrantAccounts {
				return failingGrantAccounts{GrantAccounts: authgorm.DefaultGrantAccounts(tx), lock: failure}
			}
			service := authgorm.NewGrants(open, bind, auth.PasswordPolicy{MinLength: 8}, grantDelivery{}, authgorm.GrantOptions{})
			for name, operation := range operations {
				t.Run(name, func(t *testing.T) {
					if err := operation(service); !errors.Is(err, failure) {
						t.Fatalf("lost operational error: %v", err)
					}
				})
			}
		})
	}
	lookup := authgorm.NewGrants(func() (*gorm.DB, error) { return db, nil }, func(tx *gorm.DB) authgorm.GrantAccounts {
		return failingGrantAccounts{GrantAccounts: authgorm.DefaultGrantAccounts(tx), lookup: failure}
	}, auth.PasswordPolicy{}, grantDelivery{}, authgorm.GrantOptions{})
	if _, err := lookup.RequestPasswordReset(ctx, "alice", auth.GrantClient{}); !errors.Is(err, failure) {
		t.Fatalf("lost lookup error: %v", err)
	}
}

// TestGrantIssuanceFailures preserves existing authority when counting, invalidating, or inserting a replacement fails.
func TestGrantIssuanceFailures(t *testing.T) {
	for _, kind := range []string{"reset", "verification"} {
		for _, stage := range []string{"count", "invalidate", "insert"} {
			t.Run(kind+"/"+stage, func(t *testing.T) {
				db, _ := newGrantFixture(t)
				ctx := context.Background()
				delivered := 0
				service := grantsFor(db, grantDelivery{reset: func(auth.PasswordResetDelivery) error { delivered++; return nil }, verification: func(auth.EmailVerificationDelivery) error { delivered++; return nil }}, authgorm.GrantOptions{ExposeTokens: true})
				request := func(service *authgorm.Grants) (auth.GrantRequestResult, error) {
					if kind == "reset" {
						return service.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
					}
					return service.RequestEmailVerification(ctx, 1, auth.GrantClient{})
				}
				first, err := request(service)
				if err != nil {
					t.Fatal(err)
				}
				table := "auth_password_resets"
				if kind == "verification" {
					table = "auth_email_verifications"
				}
				failure := errors.New("grant storage unavailable")
				callback := func(tx *gorm.DB) {
					if tx.Statement.Table == table {
						tx.AddError(failure)
					}
				}
				switch stage {
				case "count":
					if err := db.Callback().Query().Before("gorm:query").Register("test:issue-failure", callback); err != nil {
						t.Fatal(err)
					}
					service = grantsFor(db, grantDelivery{}, authgorm.GrantOptions{ResetResendInterval: time.Hour, VerificationResendInterval: time.Hour})
				case "invalidate":
					if err := db.Callback().Update().Before("gorm:update").Register("test:issue-failure", callback); err != nil {
						t.Fatal(err)
					}
				case "insert":
					if err := db.Callback().Create().Before("gorm:create").Register("test:issue-failure", callback); err != nil {
						t.Fatal(err)
					}
				}
				result, err := request(service)
				if !errors.Is(err, failure) || result.Token != "" || delivered != 1 {
					t.Fatalf("issuance failure: %+v %v deliveries %d", result, err, delivered)
				}
				switch stage {
				case "count":
					err = db.Callback().Query().Remove("test:issue-failure")
				case "invalidate":
					err = db.Callback().Update().Remove("test:issue-failure")
				case "insert":
					err = db.Callback().Create().Remove("test:issue-failure")
				}
				if err != nil {
					t.Fatal(err)
				}
				if kind == "reset" {
					err = service.ResetPassword(ctx, first.Token, "replacement-password")
				} else {
					err = service.VerifyEmail(ctx, first.Token)
				}
				if err != nil {
					t.Fatalf("failed issuance consumed existing authority: %v", err)
				}
			})
		}
	}
}

// TestGrantClaimStorageFailures distinguishes failed reads and claims from invalid or consumed links.
func TestGrantClaimStorageFailures(t *testing.T) {
	for _, kind := range []string{"reset", "verification"} {
		for _, stage := range []string{"read", "claim"} {
			t.Run(kind+"/"+stage, func(t *testing.T) {
				db, service := newGrantFixture(t)
				ctx := context.Background()
				var issued auth.GrantRequestResult
				var err error
				table := "auth_password_resets"
				if kind == "reset" {
					issued, err = service.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
				} else {
					table = "auth_email_verifications"
					issued, err = service.RequestEmailVerification(ctx, 1, auth.GrantClient{})
				}
				if err != nil {
					t.Fatal(err)
				}
				failure := errors.New("claim storage unavailable")
				callback := func(tx *gorm.DB) {
					if tx.Statement.Table == table {
						tx.AddError(failure)
					}
				}
				if stage == "read" {
					err = db.Callback().Query().Before("gorm:query").Register("test:claim-failure", callback)
				} else {
					err = db.Callback().Update().Before("gorm:update").Register("test:claim-failure", callback)
				}
				if err != nil {
					t.Fatal(err)
				}
				consume := func() error {
					if kind == "reset" {
						return service.ResetPassword(ctx, issued.Token, "replacement-password")
					}
					return service.VerifyEmail(ctx, issued.Token)
				}
				if err := consume(); !errors.Is(err, failure) {
					t.Fatalf("lost claim storage error: %v", err)
				}
				if stage == "read" {
					err = db.Callback().Query().Remove("test:claim-failure")
				} else {
					err = db.Callback().Update().Remove("test:claim-failure")
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := consume(); err != nil {
					t.Fatalf("failed claim consumed authority: %v", err)
				}
			})
		}
	}
}

// TestGrantValidationAndNoop leaves stored authority unchanged for malformed inputs and unchanged addresses.
func TestGrantValidationAndNoop(t *testing.T) {
	db, service := newGrantFixture(t)
	ctx := context.Background()
	reset, err := service.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
	if err != nil {
		t.Fatal(err)
	}
	for name, check := range map[string]struct {
		run  func() error
		want error
	}{
		"malformed-reset":        {func() error { return service.ResetPassword(ctx, "invalid", "replacement-password") }, auth.ErrInvalidGrant},
		"malformed-verification": {func() error { return service.VerifyEmail(ctx, "invalid") }, auth.ErrInvalidGrant},
		"weak-reset":             {func() error { return service.ResetPassword(ctx, reset.Token, "short") }, auth.ErrWeakPassword},
		"weak-change":            {func() error { return service.ChangePassword(ctx, 1, "session", "original-password", "short") }, auth.ErrWeakPassword},
		"empty-address":          {func() error { return service.ChangeEmail(ctx, 1, "  ") }, auth.ErrInvalidGrant},
	} {
		t.Run(name, func(t *testing.T) {
			if err := check.run(); !errors.Is(err, check.want) {
				t.Fatalf("validation: %v", err)
			}
		})
	}
	if err := service.ChangeEmail(ctx, 1, " ALICE@EXAMPLE.COM "); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("session lookup unavailable")
	if err := db.Callback().Query().Before("gorm:query").Register("test:session-lookup-failure", func(tx *gorm.DB) {
		if tx.Statement.Table == "auth_sessions" {
			tx.AddError(failure)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.ChangePassword(ctx, 1, "session", "original-password", "replacement-password"); !errors.Is(err, failure) {
		t.Fatalf("session lookup: %v", err)
	}
	if err := db.Callback().Query().Remove("test:session-lookup-failure"); err != nil {
		t.Fatal(err)
	}
	if err := service.ResetPassword(ctx, reset.Token, "replacement-password"); err != nil {
		t.Fatalf("rejected or unchanged operation invalidated authority: %v", err)
	}
}

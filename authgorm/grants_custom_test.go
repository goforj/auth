package authgorm_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// memberGrantAccounts demonstrates a Project's renamed table and columns without changing module storage.
type memberGrantAccounts struct{ tx *gorm.DB }

// memberGrantSelection projects the custom schema into the operation-specific account snapshot.
const memberGrantSelection = "account_id AS id, recovery_address AS email, password_digest AS password_hash, enabled AS active, verified_at AS email_verified_at"

// ByLogin resolves the Project's login fields without requiring a stock users model.
func (accounts memberGrantAccounts) ByLogin(ctx context.Context, login string) (authgorm.GrantAccount, error) {
	var row authgorm.GrantAccount
	err := accounts.tx.WithContext(ctx).Table("members").Select(memberGrantSelection).Where("handle = ? OR recovery_address = ?", login, login).Take(&row).Error
	return row, err
}

// Lock obtains the same account write reservation that the Project's login adapter uses.
func (accounts memberGrantAccounts) Lock(ctx context.Context, id int64) (authgorm.GrantAccount, error) {
	if err := accounts.tx.WithContext(ctx).Table("members").Where("account_id = ?", id).UpdateColumn("account_id", gorm.Expr("account_id")).Error; err != nil {
		return authgorm.GrantAccount{}, err
	}
	var row authgorm.GrantAccount
	err := accounts.tx.WithContext(ctx).Table("members").Select(memberGrantSelection).Where("account_id = ?", id).Take(&row).Error
	return row, err
}

// SetPassword updates the custom credential column without overwriting organization data.
func (accounts memberGrantAccounts) SetPassword(ctx context.Context, id int64, hash string, now time.Time) error {
	return accounts.tx.WithContext(ctx).Table("members").Where("account_id = ?", id).Updates(map[string]any{"password_digest": hash, "failed_login_attempts": 0, "locked_until": nil, "updated_at": now}).Error
}

// SetEmail invalidates the custom verification field alongside its recovery address.
func (accounts memberGrantAccounts) SetEmail(ctx context.Context, id int64, email string, now time.Time) error {
	return accounts.tx.WithContext(ctx).Table("members").Where("account_id = ?", id).Updates(map[string]any{"recovery_address": email, "verified_at": nil, "updated_at": now}).Error
}

// VerifyEmail writes only the current address under the Project's account lock.
func (accounts memberGrantAccounts) VerifyEmail(ctx context.Context, id int64, email string, now time.Time) error {
	return accounts.tx.WithContext(ctx).Table("members").Where("account_id = ? AND recovery_address = ?", id, email).Updates(map[string]any{"verified_at": now, "updated_at": now}).Error
}

// TestCustomGrantBinding runs normal recovery and Project profile transactions on a renamed account schema.
func TestCustomGrantBinding(t *testing.T) {
	db, _ := newGrantFixture(t)
	for _, statement := range []string{
		"ALTER TABLE users RENAME TO members",
		"ALTER TABLE members RENAME COLUMN id TO account_id",
		"ALTER TABLE members RENAME COLUMN username TO handle",
		"ALTER TABLE members RENAME COLUMN email TO recovery_address",
		"ALTER TABLE members RENAME COLUMN password_hash TO password_digest",
		"ALTER TABLE members RENAME COLUMN active TO enabled",
		"ALTER TABLE members RENAME COLUMN email_verified_at TO verified_at",
	} {
		if err := db.Exec(statement).Error; err != nil {
			t.Fatal(err)
		}
	}
	service := authgorm.NewGrants(func() (*gorm.DB, error) { return db, nil }, func(tx *gorm.DB) authgorm.GrantAccounts { return memberGrantAccounts{tx} }, auth.PasswordPolicy{MinLength: 8}, grantDelivery{}, authgorm.GrantOptions{ExposeTokens: true})
	ctx := context.Background()
	result, err := service.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ResetPassword(ctx, result.Token, "custom-password"); err != nil {
		t.Fatal(err)
	}
	var row struct {
		PasswordDigest  string
		ProjectField    string
		RecoveryAddress string
		VerifiedAt      *time.Time
	}
	if err := db.Table("members").Where("account_id = 1").Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.ProjectField != "preserved" || bcrypt.CompareHashAndPassword([]byte(row.PasswordDigest), []byte("custom-password")) != nil {
		t.Fatal("custom reset lost credential or domain data")
	}
	verification, err := service.RequestEmailVerification(ctx, 1, auth.GrantClient{})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.VerifyEmail(ctx, verification.Token); err != nil {
		t.Fatal(err)
	}
	rollback := errors.New("profile write failed")
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := service.ChangeEmailTx(ctx, tx, 1, "rollback@example.com"); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Table("members").Where("account_id = 1").UpdateColumn("project_field", "updated domain").Error; err != nil {
			return err
		}
		return service.ChangeEmailTx(ctx, tx, 1, "new@example.com")
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Table("members").Where("account_id = 1").Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.RecoveryAddress != "new@example.com" || row.VerifiedAt != nil || row.ProjectField != "updated domain" {
		t.Fatal("custom profile transaction did not preserve recovery invariants")
	}
}

// TestVerificationRollbackAndSingleWinner verifies claim rollback and cross-pool competition for one link.
func TestVerificationRollbackAndSingleWinner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "verification.db")
	db := openGrantDB(t, path)
	seedGrantDB(t, db)
	migrateGrants(t, db)
	other := openGrantDB(t, path)
	first, second := grantsFor(db, grantDelivery{}, authgorm.GrantOptions{ExposeTokens: true}), grantsFor(other, grantDelivery{}, authgorm.GrantOptions{})
	ctx := context.Background()
	result, err := first.RequestEmailVerification(ctx, 1, auth.GrantClient{})
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("verification write failed")
	if err := db.Callback().Update().Before("gorm:update").Register("test:verify-failure", func(tx *gorm.DB) {
		if changes, ok := tx.Statement.Dest.(map[string]any); ok && tx.Statement.Table == "users" {
			if _, verifies := changes["email_verified_at"]; verifies {
				tx.AddError(failure)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := first.VerifyEmail(ctx, result.Token); !errors.Is(err, failure) {
		t.Fatalf("verification write failure: %v", err)
	}
	if err := db.Callback().Update().Remove("test:verify-failure"); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, service := range []*authgorm.Grants{first, second} {
		go func(service *authgorm.Grants) { <-start; results <- service.VerifyEmail(ctx, result.Token) }(service)
	}
	close(start)
	accepted, denied := 0, 0
	for i := 0; i < 2; i++ {
		err := <-results
		if err == nil {
			accepted++
		} else if errors.Is(err, auth.ErrInvalidGrant) {
			denied++
		} else {
			t.Fatal(err)
		}
	}
	if accepted != 1 || denied != 1 {
		t.Fatalf("verification accepted %d, denied %d", accepted, denied)
	}
}

// TestGrantDenials checks expiry and stale credential/address bindings without hiding infrastructure failures.
func TestGrantDenials(t *testing.T) {
	for _, change := range []string{"expired", "credential", "address", "inactive"} {
		t.Run(change, func(t *testing.T) {
			db, service := newGrantFixture(t)
			ctx := context.Background()
			result, err := service.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "expired":
				err = db.Table("auth_password_resets").Where("user_id = 1").UpdateColumn("expires_at", time.Now().Add(-time.Hour)).Error
			case "credential":
				err = db.Table("users").Where("id = 1").UpdateColumn("password_hash", "changed-outside-adapter").Error
			case "address":
				err = db.Table("users").Where("id = 1").UpdateColumn("email", "different@example.com").Error
			case "inactive":
				err = db.Table("users").Where("id = 1").UpdateColumn("active", false).Error
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := service.ResetPassword(ctx, result.Token, "replacement-password"); !errors.Is(err, auth.ErrInvalidGrant) {
				t.Fatalf("accepted %s grant: %v", change, err)
			}
		})
	}
	failure := errors.New("storage unavailable")
	service := authgorm.NewGrants(func() (*gorm.DB, error) { return nil, failure }, authgorm.DefaultGrantAccounts, auth.PasswordPolicy{MinLength: 8}, grantDelivery{}, authgorm.GrantOptions{})
	if _, err := service.RequestPasswordReset(context.Background(), "alice", auth.GrantClient{}); !errors.Is(err, failure) {
		t.Fatal("hidden storage failure")
	}
	if err := service.ReplacePassword(context.Background(), 1, "short"); !errors.Is(err, auth.ErrWeakPassword) {
		t.Fatal("replacement skipped password policy")
	}
}

// TestGrantResendRollback preserves the usable previous link when accepting its replacement fails.
func TestGrantResendRollback(t *testing.T) {
	db, service := newGrantFixture(t)
	ctx := context.Background()
	first, err := service.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("grant insert failed")
	if err := db.Callback().Create().Before("gorm:create").Register("test:grant-failure", func(tx *gorm.DB) {
		if tx.Statement.Table == "auth_password_resets" {
			tx.AddError(failure)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.RequestPasswordReset(ctx, "alice", auth.GrantClient{}); !errors.Is(err, failure) {
		t.Fatalf("resend error: %v", err)
	}
	if err := db.Callback().Create().Remove("test:grant-failure"); err != nil {
		t.Fatal(err)
	}
	if err := service.ResetPassword(ctx, first.Token, "replacement-password"); err != nil {
		t.Fatalf("failed resend invalidated previous link: %v", err)
	}
}

// TestVerificationDeliveryAndExpiry checks address-bound post-commit delivery and expiry independently.
func TestVerificationDeliveryAndExpiry(t *testing.T) {
	db, _ := newGrantFixture(t)
	ctx := context.Background()
	failure := errors.New("verification delivery failed")
	deliveries := 0
	service := grantsFor(db, grantDelivery{verification: func(message auth.EmailVerificationDelivery) error {
		deliveries++
		var count int64
		if err := db.Table("auth_email_verifications").Where("token_hash = ? AND issued_email = ? AND used_at IS NULL", message.Token.Digest(), message.Recipient).Count(&count).Error; err != nil || count != 1 {
			t.Fatalf("verification not committed before delivery: %d %v", count, err)
		}
		return failure
	}}, authgorm.GrantOptions{ExposeTokens: true, VerificationResendInterval: time.Hour})
	first, err := service.RequestEmailVerification(ctx, 1, auth.GrantClient{})
	if err != nil || first.Token == "" || !errors.Is(first.DeliveryError, failure) {
		t.Fatalf("verification delivery result %+v: %v", first, err)
	}
	if _, err := service.RequestEmailVerification(ctx, 1, auth.GrantClient{}); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 {
		t.Fatal("throttled verification replaced usable grant")
	}
	if err := db.Table("auth_email_verifications").Where("user_id = 1").UpdateColumn("expires_at", time.Now().Add(-time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	if err := service.VerifyEmail(ctx, first.Token); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("accepted expired verification: %v", err)
	}
}

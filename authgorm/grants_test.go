package authgorm_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/session/gormsession"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// grantDelivery exposes post-commit callbacks without a network or application-owned user model.
type grantDelivery struct {
	reset        func(auth.PasswordResetDelivery) error
	verification func(auth.EmailVerificationDelivery) error
}

// SendPasswordReset delegates to the test's delivery assertion after the grant transaction returns.
func (delivery grantDelivery) SendPasswordReset(_ context.Context, message auth.PasswordResetDelivery) error {
	if delivery.reset != nil {
		return delivery.reset(message)
	}
	return nil
}

// SendEmailVerification delegates to the test's delivery assertion after the grant transaction returns.
func (delivery grantDelivery) SendEmailVerification(_ context.Context, message auth.EmailVerificationDelivery) error {
	if delivery.verification != nil {
		return delivery.verification(message)
	}
	return nil
}

// openGrantDB gives each simulated App an independent SQLite pool against a Project-owned schema.
func openGrantDB(t *testing.T, path string) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(path+"?_busy_timeout=5000&_foreign_keys=on"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(1)
	t.Cleanup(func() { pool.Close() })
	return db
}

// seedGrantDB builds the legacy tables before applying the forward migration used by adopting Projects.
func seedGrantDB(t *testing.T, db *gorm.DB) {
	t.Helper()
	statements := []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE, password_hash TEXT, active BOOLEAN, email_verified_at DATETIME, failed_login_attempts INTEGER DEFAULT 0, locked_until DATETIME, last_seen_at DATETIME, updated_at DATETIME, project_field TEXT DEFAULT 'preserved')`,
		`CREATE TABLE auth_sessions (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, refresh_token_hash TEXT NOT NULL, refresh_rotated_at DATETIME, expires_at DATETIME NOT NULL, revoked_at DATETIME, last_seen_at DATETIME, user_agent TEXT NOT NULL DEFAULT '', ip_address TEXT NOT NULL DEFAULT '', created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(user_id) REFERENCES users(id))`,
	}
	for _, table := range []string{"auth_password_resets", "auth_email_verifications"} {
		statements = append(statements, "CREATE TABLE "+table+` (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, token_hash TEXT NOT NULL UNIQUE, expires_at DATETIME NOT NULL, used_at DATETIME, user_agent TEXT NOT NULL DEFAULT '', ip_address TEXT NOT NULL DEFAULT '', created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)`)
	}
	for _, statement := range statements {
		if err := db.Exec(statement).Error; err != nil {
			t.Fatal(err)
		}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("original-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO users (id, username, email, password_hash, active) VALUES (1, 'alice', 'alice@example.com', ?, true), (2, 'inactive', 'inactive@example.com', ?, false)", string(hash), string(hash)).Error; err != nil {
		t.Fatal(err)
	}
}

// migrateGrants applies the actual SQLite forward input rather than recreating the new schema in tests.
func migrateGrants(t *testing.T, db *gorm.DB) {
	t.Helper()
	input, err := os.ReadFile("migrations/000001_grant_bindings.sqlite.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range strings.Split(string(input), ";") {
		if strings.TrimSpace(statement) != "" {
			if err := db.Exec(statement).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
}

// grantsFor binds the stock account adapter and explicit development token exposure for assertions.
func grantsFor(db *gorm.DB, delivery auth.GrantDelivery, options authgorm.GrantOptions) *authgorm.Grants {
	return authgorm.NewGrants(func() (*gorm.DB, error) { return db, nil }, authgorm.DefaultGrantAccounts, auth.PasswordPolicy{MinLength: 8}, delivery, options)
}

// newGrantFixture creates migrated storage for the grant lifecycle tests.
func newGrantFixture(t *testing.T) (*gorm.DB, *authgorm.Grants) {
	t.Helper()
	db := openGrantDB(t, filepath.Join(t.TempDir(), "grants.db"))
	seedGrantDB(t, db)
	migrateGrants(t, db)
	return db, grantsFor(db, grantDelivery{}, authgorm.GrantOptions{ExposeTokens: true})
}

// TestGrantMigration expires unknown legacy bindings while leaving sessions and account state intact.
func TestGrantMigration(t *testing.T) {
	db := openGrantDB(t, filepath.Join(t.TempDir(), "legacy.db"))
	seedGrantDB(t, db)
	for _, table := range []string{"auth_password_resets", "auth_email_verifications"} {
		if err := db.Exec("INSERT INTO "+table+" (user_id, token_hash, expires_at) VALUES (1, 'unknown-binding', ?)", time.Now().Add(time.Hour)).Error; err != nil {
			t.Fatal(err)
		}
	}
	migrateGrants(t, db)
	for _, table := range []string{"auth_password_resets", "auth_email_verifications"} {
		var count int64
		if err := db.Table(table).Where("used_at IS NOT NULL AND issued_email = ''").Count(&count).Error; err != nil || count != 1 {
			t.Fatalf("legacy %s count %d: %v", table, count, err)
		}
	}
}

// TestGrantDeliveryAndResends checks commit-before-delivery, uniform responses, and resend supersession.
func TestGrantDeliveryAndResends(t *testing.T) {
	db, _ := newGrantFixture(t)
	ctx := context.Background()
	deliveryFailure := errors.New("delivery unavailable")
	var delivered auth.PasswordResetDelivery
	service := grantsFor(db, grantDelivery{reset: func(message auth.PasswordResetDelivery) error {
		var count int64
		if err := db.Table("auth_password_resets").Where("token_hash = ? AND used_at IS NULL", message.Token.Digest()).Count(&count).Error; err != nil || count != 1 {
			t.Fatalf("grant not committed before delivery: count %d, %v", count, err)
		}
		delivered = message
		return deliveryFailure
	}}, authgorm.GrantOptions{})
	for _, login := range []string{"", "missing", "inactive"} {
		result, err := service.RequestPasswordReset(ctx, login, auth.GrantClient{})
		if err != nil || result.Token != "" || result.DeliveryError != nil {
			t.Fatalf("public denial response %+v: %v", result, err)
		}
	}
	result, err := service.RequestPasswordReset(ctx, " ALICE@EXAMPLE.COM ", auth.GrantClient{UserAgent: " browser "})
	if err != nil || result.Token != "" || !errors.Is(result.DeliveryError, deliveryFailure) {
		t.Fatalf("delivery result %+v: %v", result, err)
	}
	if delivered.Recipient != "alice@example.com" || delivered.Client.UserAgent != "browser" {
		t.Fatal("delivery leaked or changed recipient metadata")
	}
	first := delivered.Token.Encode()
	throttled := grantsFor(db, grantDelivery{reset: func(auth.PasswordResetDelivery) error { t.Fatal("throttled resend delivered"); return nil }}, authgorm.GrantOptions{ResetResendInterval: time.Hour})
	if _, err := throttled.RequestPasswordReset(ctx, "alice", auth.GrantClient{}); err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := db.Table("auth_password_resets").Where("used_at IS NULL").Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("throttle changed active grant: %d %v", count, err)
	}
	if _, err := service.RequestPasswordReset(ctx, "alice", auth.GrantClient{}); err != nil {
		t.Fatal(err)
	}
	if err := service.ResetPassword(ctx, first, "replacement-password"); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("superseded grant: %v", err)
	}
	if err := service.ResetPassword(ctx, delivered.Token.Encode(), "replacement-password"); err != nil {
		t.Fatalf("failed delivery lost committed grant: %v", err)
	}
}

// TestResetSingleWinner checks cross-pool claiming, targeted password writes, and session revocation.
func TestResetSingleWinner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.db")
	db := openGrantDB(t, path)
	seedGrantDB(t, db)
	migrateGrants(t, db)
	other := openGrantDB(t, path)
	first, second := grantsFor(db, grantDelivery{}, authgorm.GrantOptions{ExposeTokens: true}), grantsFor(other, grantDelivery{}, authgorm.GrantOptions{})
	ctx := context.Background()
	_, _, err := gormsession.New(func() (*gorm.DB, error) { return other, nil }, 0).Create(ctx, 1, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := first.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, service := range []*authgorm.Grants{first, second} {
		go func(service *authgorm.Grants) {
			<-start
			results <- service.ResetPassword(ctx, result.Token, "replacement-password")
		}(service)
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
		t.Fatalf("accepted %d, denied %d", accepted, denied)
	}
	var row struct {
		PasswordHash string
		ProjectField string
	}
	if err := db.Table("users").Where("id = 1").Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.ProjectField != "preserved" || bcrypt.CompareHashAndPassword([]byte(row.PasswordHash), []byte("replacement-password")) != nil {
		t.Fatal("reset changed domain fields or failed to replace credential")
	}
	var count int64
	if err := other.Table("auth_sessions").Where("user_id = 1 AND revoked_at IS NULL").Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("live sessions after reset: %d %v", count, err)
	}
}

// TestResetRollback proves a failed session revocation rolls back the claim and password together.
func TestResetRollback(t *testing.T) {
	db, service := newGrantFixture(t)
	ctx := context.Background()
	result, err := service.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("session revocation failed")
	if err := db.Callback().Update().Before("gorm:update").Register("test:revoke-failure", func(tx *gorm.DB) {
		if tx.Statement.Table == "auth_sessions" {
			tx.AddError(failure)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.ResetPassword(ctx, result.Token, "replacement-password"); !errors.Is(err, failure) {
		t.Fatalf("reset failure: %v", err)
	}
	if err := db.Callback().Update().Remove("test:revoke-failure"); err != nil {
		t.Fatal(err)
	}
	var row struct{ PasswordHash string }
	if err := db.Table("users").Where("id = 1").Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if bcrypt.CompareHashAndPassword([]byte(row.PasswordHash), []byte("original-password")) != nil {
		t.Fatal("failed reset changed credential")
	}
	if err := service.ResetPassword(ctx, result.Token, "replacement-password"); err != nil {
		t.Fatalf("rollback consumed grant: %v", err)
	}
}

// TestVerificationAddressBinding checks address changes and independent conditional single-use claims.
func TestVerificationAddressBinding(t *testing.T) {
	db, service := newGrantFixture(t)
	ctx := context.Background()
	verification, err := service.RequestEmailVerification(ctx, 1, auth.GrantClient{})
	if err != nil {
		t.Fatal(err)
	}
	reset, err := service.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ChangeEmail(ctx, 1, "new@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := service.VerifyEmail(ctx, verification.Token); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("verified old address: %v", err)
	}
	if err := service.ResetPassword(ctx, reset.Token, "replacement-password"); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("old address retained recovery: %v", err)
	}
	verification, err = service.RequestEmailVerification(ctx, 1, auth.GrantClient{})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.VerifyEmail(ctx, verification.Token); err != nil {
		t.Fatal(err)
	}
	if err := service.VerifyEmail(ctx, verification.Token); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("verification replay: %v", err)
	}
	var row struct {
		Email           string
		EmailVerifiedAt *time.Time
		ProjectField    string
	}
	if err := db.Table("users").Where("id = 1").Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.Email != "new@example.com" || row.EmailVerifiedAt == nil || row.ProjectField != "preserved" {
		t.Fatal("verification changed unrelated fields")
	}
	result, err := service.RequestEmailVerification(ctx, 1, auth.GrantClient{})
	if err != nil || result.Token != "" {
		t.Fatalf("already verified account got another grant: %v", err)
	}
}

// TestPasswordReplacementModes separates operator revocation from authenticated current-session continuity.
func TestPasswordReplacementModes(t *testing.T) {
	db, service := newGrantFixture(t)
	ctx := context.Background()
	sessions := gormsession.New(func() (*gorm.DB, error) { return db, nil }, 0)
	current, _, err := sessions.Create(ctx, 1, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := sessions.Create(ctx, 1, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	reset, err := service.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ChangePassword(ctx, 1, current.ID, "wrong-password", "replacement-password"); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("wrong current password: %v", err)
	}
	if err := service.ChangePassword(ctx, 1, "missing-session", "original-password", "replacement-password"); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("unowned session: %v", err)
	}
	if err := service.ChangePassword(ctx, 1, current.ID, "original-password", "replacement-password"); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Active(ctx, current.ID); err != nil {
		t.Fatalf("lost current session: %v", err)
	}
	if _, err := sessions.Active(ctx, other.ID); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("other session active: %v", err)
	}
	if err := service.ResetPassword(ctx, reset.Token, "another-password"); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("old reset survived change: %v", err)
	}
	if err := service.ReplacePassword(ctx, 1, "operator-password"); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Active(ctx, current.ID); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("operator reset retained session: %v", err)
	}
}

// TestProviderOnlyRecovery requires an existing local credential for public recovery,
// including legacy provider accounts that stored an unusable placeholder.
func TestProviderOnlyRecovery(t *testing.T) {
	const oldPlaceholder = "$2a$10$7EqJtq98hPqEX7fNZaFWoOHi9r4XN0S7MsOoJ162i3A1Q9nX6F6e6"
	for _, hash := range []string{"", oldPlaceholder, "unusable"} {
		db, grants := newGrantFixture(t)
		ctx := context.Background()
		before, err := grants.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
		if err != nil || before.Token == "" {
			t.Fatalf("issue existing local credential grant: %v", err)
		}
		if err := db.Table("users").Where("id = ?", 1).Update("password_hash", hash).Error; err != nil {
			t.Fatal(err)
		}
		after, err := grants.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
		if err != nil || after.Token != "" || after.DeliveryError != nil {
			t.Fatalf("provider-only recovery outcome: %v", err)
		}
		if err := grants.ResetPassword(ctx, before.Token, "new-password"); !errors.Is(err, auth.ErrInvalidGrant) {
			t.Fatalf("earlier reset survived removal: %v", err)
		}
		if err := grants.ChangePassword(ctx, 1, "session", "original-password", "new-password"); !errors.Is(err, auth.ErrInvalidGrant) {
			t.Fatalf("provider-only password change: %v", err)
		}
		if err := grants.ReplacePassword(ctx, 1, "operator-provisioned"); err != nil {
			t.Fatalf("trusted operator provisioning: %v", err)
		}
		recovered, err := grants.RequestPasswordReset(ctx, "alice", auth.GrantClient{})
		if err != nil || recovered.Token == "" {
			t.Fatalf("recovery after trusted provision: %v", err)
		}
	}
}

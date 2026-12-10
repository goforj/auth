package authgorm_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/session/gormsession"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// loginUser includes Project-owned domain data that auth mutations must preserve.
type loginUser struct {
	ID                  int64  `gorm:"primaryKey"`
	Username            string `gorm:"uniqueIndex"`
	Email               string
	PasswordHash        string
	Active              bool
	FailedLoginAttempts int
	LockedUntil         *time.Time
	LastLoginAt         *time.Time
	LastSeenAt          *time.Time
	UpdatedAt           time.Time
	OrganizationID      int64 `gorm:"not null;check:organization_id > 0"`
}

// TableName reproduces the stock users mapping with a required Project field.
func (loginUser) TableName() string { return "users" }

// loginDB creates the existing authentication tables without invoking library migrations.
func loginDB(t *testing.T) (*gorm.DB, auth.LoginInput) {
	t.Helper()
	db, _ := openEnrollment(t, filepath.Join(t.TempDir(), "login.db"))
	if err := db.AutoMigrate(&loginUser{}, &gormsession.Record{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`CREATE TABLE auth_login_attempts (id INTEGER PRIMARY KEY, scope TEXT NOT NULL, identifier TEXT NOT NULL, ip_address TEXT NOT NULL, failed_attempts INTEGER NOT NULL DEFAULT 0, first_failed_at DATETIME, last_failed_at DATETIME, blocked_until DATETIME, created_at DATETIME, updated_at DATETIME, UNIQUE(scope, identifier, ip_address))`).Error; err != nil {
		t.Fatal(err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("Secret-pass"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&loginUser{ID: 1, Username: "Alice", Email: "alice@example.com", PasswordHash: string(hash), Active: true, OrganizationID: 42}).Error; err != nil {
		t.Fatal(err)
	}
	return db, auth.LoginInput{Login: " ALICE ", Password: "Secret-pass", UserAgent: " browser ", IPAddress: " 127.0.0.1:1234 "}
}

// localLogin keeps ordinary App composition visible in package tests.
func localLogin(db *gorm.DB, policy auth.LoginPolicy) *authgorm.LocalAuthentication {
	return authgorm.NewLocalAuthentication(func() (*gorm.DB, error) { return db, nil }, authgorm.DefaultLocalAccounts, policy)
}

// TestLocalLogin checks configured lifetimes, identity mapping, and targeted account updates.
func TestLocalLogin(t *testing.T) {
	db, input := loginDB(t)
	policy := auth.LoginPolicy{SessionTTL: time.Hour, RememberTTL: 7 * 24 * time.Hour}
	login := localLogin(db, policy)
	if err := db.Model(&loginUser{}).Where("id = 1").Update("failed_login_attempts", 2).Error; err != nil {
		t.Fatal(err)
	}
	for _, remember := range []bool{false, true} {
		input.Remember = remember
		before := time.Now()
		result, err := login.Authenticate(context.Background(), input)
		if err != nil || result.AccountID != 1 || result.Username != "Alice" || result.Refresh.SessionID() == "" {
			t.Fatalf("result = %+v, error = %v", result, err)
		}
		want := policy.SessionTTL
		if remember {
			want = policy.RememberTTL
		}
		if result.ExpiresAt.Before(before.Add(want)) || result.ExpiresAt.After(time.Now().Add(want)) {
			t.Fatalf("incorrect session lifetime: %s", result.ExpiresAt)
		}
		var row gormsession.Record
		if err := db.First(&row, "id = ?", result.Refresh.SessionID()).Error; err != nil || !result.Refresh.Matches(row.RefreshTokenHash) || row.UserAgent != "browser" || row.IPAddress != "127.0.0.1" {
			t.Fatalf("stored session = %+v, error = %v", row, err)
		}
	}
	var user loginUser
	if err := db.First(&user, 1).Error; err != nil || user.FailedLoginAttempts != 0 || user.LockedUntil != nil || user.LastLoginAt == nil || user.LastSeenAt == nil || user.OrganizationID != 42 {
		t.Fatalf("stored account = %+v, error = %v", user, err)
	}
	input.Login = "ALICE@EXAMPLE.COM"
	if _, err := login.Authenticate(context.Background(), input); err != nil {
		t.Fatal(err)
	}
}

// customLoginMember uses Project-owned names for every credential field and requires an organization.
type customLoginMember struct {
	ID              int64 `gorm:"primaryKey"`
	Handle          string
	RecoveryAddress string
	Secret          string
	Enabled         bool
	Failures        int
	BlockedUntil    *time.Time
	SignedInAt      *time.Time
	OrganizationID  int64 `gorm:"not null;check:organization_id > 0"`
}

// domainLoginAccounts demonstrates a Project-owned binding for a schema that differs from stock users.
type domainLoginAccounts struct{ tx *gorm.DB }

// ByLogin translates the custom credential fields without requiring methods on the Project model.
func (accounts domainLoginAccounts) ByLogin(ctx context.Context, login string) (auth.Credential, error) {
	var row customLoginMember
	err := accounts.tx.WithContext(ctx).Where("LOWER(handle) = ? OR LOWER(recovery_address) = ?", login, login).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return auth.Credential{}, auth.ErrAccountNotFound
	}
	return auth.Credential{ID: row.ID, Username: row.Handle, PasswordHash: row.Secret, Active: row.Enabled, FailedLoginAttempts: row.Failures, LockedUntil: row.BlockedUntil}, err
}

// RecordFailure keeps the Project counter atomic and uses the same configured lockout policy.
func (accounts domainLoginAccounts) RecordFailure(ctx context.Context, id int64, policy auth.LoginPolicy, now time.Time) (bool, error) {
	query := accounts.tx.WithContext(ctx).Model(&customLoginMember{}).Where("id = ? AND enabled = ? AND (blocked_until IS NULL OR blocked_until <= ?)", id, true, now)
	if err := query.UpdateColumn("failures", gorm.Expr("failures + 1")).Error; err != nil {
		return false, err
	}
	var row customLoginMember
	if err := accounts.tx.WithContext(ctx).First(&row, id).Error; err != nil {
		return false, err
	}
	if row.BlockedUntil != nil && row.BlockedUntil.After(now) {
		return true, nil
	}
	if row.Failures >= policy.LockoutAttempts {
		return true, query.Updates(map[string]any{"failures": 0, "blocked_until": now.Add(policy.LockoutDuration)}).Error
	}
	return false, nil
}

// CompleteLogin guards the observed custom hash and eligibility before writing auth-only fields.
func (accounts domainLoginAccounts) CompleteLogin(ctx context.Context, observed auth.Credential, now time.Time) (bool, error) {
	result := accounts.tx.WithContext(ctx).Model(&customLoginMember{}).Where("id = ? AND secret = ? AND enabled = ? AND (blocked_until IS NULL OR blocked_until <= ?)", observed.ID, observed.PasswordHash, true, now).Updates(map[string]any{"failures": 0, "blocked_until": nil, "signed_in_at": now})
	return result.RowsAffected == 1, result.Error
}

// TestCustomLocalLogin binds a Project model with different columns through the same login operation.
func TestCustomLocalLogin(t *testing.T) {
	db, input := loginDB(t)
	if err := db.AutoMigrate(&customLoginMember{}); err != nil {
		t.Fatal(err)
	}
	var stock loginUser
	if err := db.First(&stock, 1).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&customLoginMember{ID: 2, Handle: stock.Username, RecoveryAddress: stock.Email, Secret: stock.PasswordHash, Enabled: true, OrganizationID: 42}).Error; err != nil {
		t.Fatal(err)
	}
	bind := func(tx *gorm.DB) authgorm.LocalAccounts { return domainLoginAccounts{tx: tx} }
	login := authgorm.NewLocalAuthentication(func() (*gorm.DB, error) { return db, nil }, bind, auth.LoginPolicy{LockoutAttempts: 2})
	if result, err := login.Authenticate(context.Background(), input); err != nil || result.AccountID != 2 {
		t.Fatalf("custom identity = %d, error = %v", result.AccountID, err)
	}
	input.Password = "wrong"
	if _, err := login.Authenticate(context.Background(), input); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatal(err)
	}
	if _, err := login.Authenticate(context.Background(), input); !errors.Is(err, auth.ErrAccountLocked) {
		t.Fatal(err)
	}
	var got customLoginMember
	if err := db.Take(&got).Error; err != nil || got.OrganizationID != 42 || got.Failures != 0 || got.BlockedUntil == nil || got.SignedInAt == nil {
		t.Fatalf("custom account = %+v, error = %v", got, err)
	}
}

// TestLocalDenials preserves missing/inactive/bad-password errors and rate-limit-before-lockout precedence.
func TestLocalDenials(t *testing.T) {
	for _, name := range []string{"missing", "inactive", "bad password", "locked", "empty"} {
		t.Run(name, func(t *testing.T) {
			db, input := loginDB(t)
			want := auth.ErrInvalidCredentials
			switch name {
			case "missing":
				input.Login = "missing"
			case "inactive":
				db.Model(&loginUser{}).Where("id = 1").Update("active", false)
			case "bad password":
				input.Password = "wrong"
			case "locked":
				db.Model(&loginUser{}).Where("id = 1").Update("locked_until", time.Now().Add(time.Hour))
				want = auth.ErrAccountLocked
			case "empty":
				input.Login = "  "
			}
			if got, err := localLogin(db, auth.LoginPolicy{}).Authenticate(context.Background(), input); !errors.Is(err, want) || got.AccountID != 0 || got.Refresh.SessionID() != "" {
				t.Fatalf("result = %+v, error = %v", got, err)
			}
		})
	}
	db, input := loginDB(t)
	login := localLogin(db, auth.LoginPolicy{LockoutAttempts: 2, RateLimitAttempts: 2, LockoutDuration: time.Hour, RateLimitDuration: time.Hour})
	input.Password = "wrong"
	if _, err := login.Authenticate(context.Background(), input); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatal(err)
	}
	if _, err := login.Authenticate(context.Background(), input); !errors.Is(err, auth.ErrAccountLocked) {
		t.Fatal(err)
	}
	if _, err := login.Authenticate(context.Background(), input); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatal(err)
	}
	input.IPAddress = "other-IP"
	if _, err := login.Authenticate(context.Background(), input); !errors.Is(err, auth.ErrAccountLocked) {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	if err := db.Model(&loginUser{}).Where("id = 1").Update("locked_until", past).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Table("auth_login_attempts").Where("1=1").Update("blocked_until", past).Error; err != nil {
		t.Fatal(err)
	}
	input.IPAddress = "127.0.0.1"
	if _, err := login.Authenticate(context.Background(), input); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatal(err)
	}
	var attempt struct {
		FailedAttempts int
		BlockedUntil   *time.Time
	}
	if err := db.Table("auth_login_attempts").Take(&attempt).Error; err != nil || attempt.FailedAttempts != 1 || attempt.BlockedUntil != nil {
		t.Fatalf("expired-block attempts = %+v, error = %v", attempt, err)
	}
	input.Password = "Secret-pass"
	if _, err := login.Authenticate(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := db.Table("auth_login_attempts").Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("tracker count = %d, error = %v", count, err)
	}
}

// TestMissingLoginThrottle applies pressure to one login/IP pair without revealing account existence.
func TestMissingLoginThrottle(t *testing.T) {
	db, input := loginDB(t)
	input.Login = "missing"
	login := localLogin(db, auth.LoginPolicy{RateLimitAttempts: 2})
	for _, want := range []error{auth.ErrInvalidCredentials, auth.ErrRateLimited, auth.ErrRateLimited} {
		if _, err := login.Authenticate(context.Background(), input); !errors.Is(err, want) {
			t.Fatal(err)
		}
	}
	input.IPAddress = "[::1]:20"
	if _, err := login.Authenticate(context.Background(), input); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatal(err)
	}
}

// TestConcurrentLoginFailures proves account-wide increments survive distinct IP trackers and App pools.
func TestConcurrentLoginFailures(t *testing.T) {
	db, input := loginDB(t)
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(10)
	input.Password = "wrong"
	login := localLogin(db, auth.LoginPolicy{LockoutAttempts: 4, RateLimitAttempts: 100})
	start := make(chan struct{})
	results := make(chan error, 4)
	for _, ip := range []string{"one", "two", "three", "four"} {
		go func(ip string) {
			<-start
			request := input
			request.IPAddress = ip
			_, err := login.Authenticate(context.Background(), request)
			results <- err
		}(ip)
	}
	close(start)
	locked := 0
	for i := 0; i < 4; i++ {
		err := <-results
		if errors.Is(err, auth.ErrAccountLocked) {
			locked++
		} else if !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatal(err)
		}
	}
	var user loginUser
	if err := db.First(&user, 1).Error; err != nil || user.FailedLoginAttempts != 0 || user.LockedUntil == nil || locked != 1 {
		t.Fatalf("failure count = %d, locked results = %d, error = %v", user.FailedLoginAttempts, locked, err)
	}
}

// failingAccounts exercises adapter failures without replacing the database transaction boundary.
type failingAccounts struct {
	authgorm.LocalAccounts
	readErr, errorFailure, errorComplete error
	completeFalse                        bool
}

// ByLogin surfaces storage failures distinctly from missing accounts.
func (accounts failingAccounts) ByLogin(ctx context.Context, login string) (auth.Credential, error) {
	if accounts.readErr != nil {
		return auth.Credential{}, accounts.readErr
	}
	return accounts.LocalAccounts.ByLogin(ctx, login)
}

// RecordFailure surfaces a failed account write so the surrounding throttle update rolls back.
func (accounts failingAccounts) RecordFailure(ctx context.Context, id int64, policy auth.LoginPolicy, now time.Time) (bool, error) {
	if accounts.errorFailure != nil {
		return false, accounts.errorFailure
	}
	return accounts.LocalAccounts.RecordFailure(ctx, id, policy, now)
}

// CompleteLogin can reproduce an infrastructure error or a failed credential guard.
func (accounts failingAccounts) CompleteLogin(ctx context.Context, observed auth.Credential, now time.Time) (bool, error) {
	if accounts.errorComplete != nil {
		return false, accounts.errorComplete
	}
	if accounts.completeFalse {
		return false, nil
	}
	return accounts.LocalAccounts.CompleteLogin(ctx, observed, now)
}

// TestLocalLoginFailures rolls back auth state when adapters or session persistence fail.
func TestLocalLoginFailures(t *testing.T) {
	for _, name := range []string{"provider", "cancelled", "outside read", "transaction read", "account failure", "complete error", "guard denial", "session insert", "attempt read", "attempt insert", "attempt save", "attempt delete", "begin", "commit"} {
		t.Run(name, func(t *testing.T) {
			db, input := loginDB(t)
			target := errors.New("injected storage failure")
			want := target
			expectedFailures := 0
			if name == "session insert" || name == "attempt delete" || name == "commit" {
				expectedFailures = 2
				if err := db.Model(&loginUser{}).Where("id = 1").Update("failed_login_attempts", expectedFailures).Error; err != nil {
					t.Fatal(err)
				}
				if err := db.Exec("INSERT INTO auth_login_attempts (scope, identifier, ip_address, failed_attempts) VALUES ('login', 'alice', '127.0.0.1', 2)").Error; err != nil {
					t.Fatal(err)
				}
			}
			ctx := context.Background()
			open := func() (*gorm.DB, error) { return db, nil }
			reads := 0
			bind := func(tx *gorm.DB) authgorm.LocalAccounts {
				reads++
				accounts := failingAccounts{LocalAccounts: authgorm.DefaultLocalAccounts(tx)}
				if name == "outside read" || name == "transaction read" && reads > 1 {
					accounts.readErr = target
				}
				if name == "account failure" {
					accounts.errorFailure = target
				}
				if name == "complete error" {
					accounts.errorComplete = target
				}
				if name == "guard denial" {
					accounts.completeFalse = true
				}
				return accounts
			}
			switch name {
			case "provider":
				open = func() (*gorm.DB, error) { return nil, target }
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				want = context.Canceled
			case "account failure", "attempt save":
				input.Password = "wrong"
			case "guard denial":
				want = auth.ErrInvalidCredentials
			case "begin":
				pool, _ := db.DB()
				pool.Close()
				want = nil
			}
			if name == "attempt read" {
				db.Callback().Query().Before("gorm:query").Register("fail_read", func(tx *gorm.DB) {
					if tx.Statement.Table == "auth_login_attempts" {
						tx.AddError(target)
					}
				})
			}
			if name == "session insert" || name == "attempt insert" {
				table := "auth_sessions"
				if name == "attempt insert" {
					table = "auth_login_attempts"
				}
				db.Callback().Create().Before("gorm:create").Register("fail_create", func(tx *gorm.DB) {
					if tx.Statement.Table == table {
						tx.AddError(target)
					}
				})
			}
			if name == "attempt save" {
				db.Callback().Update().Before("gorm:update").Register("fail_save", func(tx *gorm.DB) {
					if tx.Statement.Table == "auth_login_attempts" {
						tx.AddError(target)
					}
				})
			}
			if name == "attempt delete" {
				db.Callback().Delete().Before("gorm:delete").Register("fail_delete", func(tx *gorm.DB) { tx.AddError(target) })
			}
			if name == "commit" {
				if err := db.Exec(`CREATE TABLE deferred_login (parent_id INTEGER REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED)`).Error; err != nil {
					t.Fatal(err)
				}
				db.Callback().Create().After("gorm:create").Register("fail_commit", func(tx *gorm.DB) {
					if tx.Statement.Table == "auth_sessions" {
						tx.Exec("INSERT INTO deferred_login (parent_id) VALUES (999)")
					}
				})
				want = nil
			}
			result, err := authgorm.NewLocalAuthentication(open, bind, auth.LoginPolicy{}).Authenticate(ctx, input)
			if err == nil || want != nil && !errors.Is(err, want) || result.AccountID != 0 || result.Refresh.SessionID() != "" {
				t.Fatalf("result = %+v, error = %v", result, err)
			}
			if name == "begin" {
				return
			}
			var user loginUser
			if err := db.First(&user, 1).Error; err != nil || user.FailedLoginAttempts != expectedFailures || user.LastLoginAt != nil {
				t.Fatalf("rollback user = %+v, error = %v", user, err)
			}
			if expectedFailures != 0 {
				var attempt struct{ FailedAttempts int }
				if err := db.Table("auth_login_attempts").Take(&attempt).Error; err != nil || attempt.FailedAttempts != expectedFailures {
					t.Fatalf("rollback attempts = %d, error = %v", attempt.FailedAttempts, err)
				}
			}
			var sessions int64
			if err := db.Model(&gormsession.Record{}).Count(&sessions).Error; err != nil || sessions != 0 {
				t.Fatalf("sessions = %d, error = %v", sessions, err)
			}
		})
	}
}

// synchronizedAccounts provides a typed composition seam to coordinate competing reset transactions.
type synchronizedAccounts struct {
	authgorm.LocalAccounts
	afterRead     func()
	afterComplete func()
}

// ByLogin pauses after the bcrypt snapshot has been captured outside the login transaction.
func (accounts synchronizedAccounts) ByLogin(ctx context.Context, login string) (auth.Credential, error) {
	credential, err := accounts.LocalAccounts.ByLogin(ctx, login)
	accounts.afterRead()
	return credential, err
}

// CompleteLogin pauses while the account write lock protects subsequent session insertion.
func (accounts synchronizedAccounts) CompleteLogin(ctx context.Context, credential auth.Credential, now time.Time) (bool, error) {
	matched, err := accounts.LocalAccounts.CompleteLogin(ctx, credential, now)
	accounts.afterComplete()
	return matched, err
}

// TestLocalCredentialGuard rejects a prepared credential after an authoritative account change.
func TestLocalCredentialGuard(t *testing.T) {
	for _, column := range []string{"password_hash", "active", "locked_until"} {
		t.Run(column, func(t *testing.T) {
			db, input := loginDB(t)
			read := make(chan struct{})
			resume := make(chan struct{})
			var once sync.Once
			bind := func(tx *gorm.DB) authgorm.LocalAccounts {
				return synchronizedAccounts{LocalAccounts: authgorm.DefaultLocalAccounts(tx), afterRead: func() { once.Do(func() { close(read); <-resume }) }, afterComplete: func() {}}
			}
			login := authgorm.NewLocalAuthentication(func() (*gorm.DB, error) { return db, nil }, bind, auth.LoginPolicy{})
			finished := make(chan error, 1)
			go func() { _, err := login.Authenticate(context.Background(), input); finished <- err }()
			<-read
			var value any = "replaced hash"
			if column == "active" {
				value = false
			}
			if column == "locked_until" {
				value = time.Now().Add(time.Hour)
			}
			if err := db.Model(&loginUser{}).Where("id = 1").Update(column, value).Error; err != nil {
				t.Fatal(err)
			}
			close(resume)
			want := auth.ErrInvalidCredentials
			if column == "locked_until" {
				want = auth.ErrAccountLocked
			}
			if err := <-finished; !errors.Is(err, want) {
				t.Fatal(err)
			}
		})
	}
}

// loginDelivery satisfies trusted reset composition without introducing external I/O.
type loginDelivery struct{}

// SendPasswordReset keeps the operator-reset test independent of network delivery.
func (loginDelivery) SendPasswordReset(context.Context, auth.PasswordResetDelivery) error { return nil }

// SendEmailVerification keeps the operator-reset test independent of network delivery.
func (loginDelivery) SendEmailVerification(context.Context, auth.EmailVerificationDelivery) error {
	return nil
}

// TestLoginCompetingPasswordReset exercises both transaction orderings through the normal reset API.
func TestLoginCompetingPasswordReset(t *testing.T) {
	for _, ordering := range []string{"reset first", "login first"} {
		t.Run(ordering, func(t *testing.T) {
			db, input := loginDB(t)
			if err := db.Exec("ALTER TABLE users ADD COLUMN email_verified_at DATETIME").Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Exec("CREATE TABLE auth_password_resets (id INTEGER PRIMARY KEY, user_id INTEGER, used_at DATETIME, updated_at DATETIME)").Error; err != nil {
				t.Fatal(err)
			}
			resetAtLock := make(chan struct{})
			var resetOnce sync.Once
			resetBinding := func(tx *gorm.DB) authgorm.GrantAccounts {
				return resetLockAccounts{GrantAccounts: authgorm.DefaultGrantAccounts(tx), beforeLock: func() { resetOnce.Do(func() { close(resetAtLock) }) }}
			}
			grants := authgorm.NewGrants(func() (*gorm.DB, error) { return db, nil }, resetBinding, auth.PasswordPolicy{MinLength: 8}, loginDelivery{}, authgorm.GrantOptions{})
			paused := make(chan struct{})
			resume := make(chan struct{})
			var once sync.Once
			pause := func() { once.Do(func() { close(paused); <-resume }) }
			bind := func(tx *gorm.DB) authgorm.LocalAccounts {
				afterRead, afterComplete := func() {}, func() {}
				if ordering == "reset first" {
					afterRead = pause
				} else {
					afterComplete = pause
				}
				return synchronizedAccounts{LocalAccounts: authgorm.DefaultLocalAccounts(tx), afterRead: afterRead, afterComplete: afterComplete}
			}
			login := authgorm.NewLocalAuthentication(func() (*gorm.DB, error) { return db, nil }, bind, auth.LoginPolicy{})
			type outcome struct {
				result auth.LoginResult
				err    error
			}
			finished := make(chan outcome, 1)
			go func() {
				result, err := login.Authenticate(context.Background(), input)
				finished <- outcome{result, err}
			}()
			<-paused
			resetDone := make(chan error, 1)
			if ordering == "reset first" {
				resetDone <- grants.ReplacePassword(context.Background(), 1, "Replacement-pass")
			} else {
				go func() { resetDone <- grants.ReplacePassword(context.Background(), 1, "Replacement-pass") }()
				<-resetAtLock
			}
			close(resume)
			got := <-finished
			if err := <-resetDone; err != nil {
				t.Fatal(err)
			}
			if ordering == "reset first" {
				if !errors.Is(got.err, auth.ErrInvalidCredentials) || got.result.AccountID != 0 {
					t.Fatalf("stale credential authenticated: %v", got.err)
				}
			} else {
				if got.err != nil {
					t.Fatal(got.err)
				}
				store := gormsession.New(func() (*gorm.DB, error) { return db, nil }, 0)
				if _, err := store.Active(context.Background(), got.result.Refresh.SessionID()); !errors.Is(err, gormsession.ErrInactive) {
					t.Fatalf("reset retained login session: %v", err)
				}
			}
			input.Password = "Replacement-pass"
			if _, err := localLogin(db, auth.LoginPolicy{}).Authenticate(context.Background(), input); err != nil {
				t.Fatalf("new password failed: %v", err)
			}
		})
	}
}

// TestLoginRechecksThrottle prevents a bcrypt result from bypassing a block committed while it was prepared.
func TestLoginRechecksThrottle(t *testing.T) {
	db, input := loginDB(t)
	read, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	bind := func(tx *gorm.DB) authgorm.LocalAccounts {
		return synchronizedAccounts{LocalAccounts: authgorm.DefaultLocalAccounts(tx), afterRead: func() { once.Do(func() { close(read); <-resume }) }, afterComplete: func() {}}
	}
	login := authgorm.NewLocalAuthentication(func() (*gorm.DB, error) { return db, nil }, bind, auth.LoginPolicy{RateLimitAttempts: 1})
	finished := make(chan error, 1)
	go func() { _, err := login.Authenticate(context.Background(), input); finished <- err }()
	<-read
	wrong := input
	wrong.Password = "wrong"
	if _, err := localLogin(db, auth.LoginPolicy{RateLimitAttempts: 1}).Authenticate(context.Background(), wrong); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatal(err)
	}
	close(resume)
	if err := <-finished; !errors.Is(err, auth.ErrRateLimited) {
		t.Fatal(err)
	}
}

// TestStockLocalAccountFailures exercises the stock adapter's guarded updates and database failures directly.
func TestStockLocalAccountFailures(t *testing.T) {
	for _, name := range []string{"increment update", "increment read", "lock update", "complete update", "stale hash", "confirmation read", "unchanged rows"} {
		t.Run(name, func(t *testing.T) {
			db, _ := loginDB(t)
			accounts := authgorm.DefaultLocalAccounts(db)
			observed, err := accounts.ByLogin(context.Background(), "alice")
			if err != nil {
				t.Fatal(err)
			}
			target := errors.New("stock adapter storage failure")
			updates := 0
			if name == "increment update" || name == "lock update" || name == "complete update" {
				db.Callback().Update().Before("gorm:update").Register("fail_stock_update", func(tx *gorm.DB) {
					updates++
					if name != "lock update" || updates == 2 {
						tx.AddError(target)
					}
				})
			}
			if name == "unchanged rows" {
				db.Callback().Update().After("gorm:update").Register("mysql_unchanged_rows", func(tx *gorm.DB) { tx.RowsAffected = 0 })
			}
			if name == "stale hash" || name == "confirmation read" {
				observed.PasswordHash = "superseded"
			}
			if name == "confirmation read" {
				db.Callback().Query().Before("gorm:query").Register("fail_confirmation_read", func(tx *gorm.DB) { tx.AddError(target) })
			}
			var matched bool
			err = db.Transaction(func(tx *gorm.DB) error {
				accounts := authgorm.DefaultLocalAccounts(tx)
				var err error
				if name == "increment update" || name == "increment read" || name == "lock update" {
					id := int64(1)
					if name == "increment read" {
						id = 99
					}
					_, err = accounts.RecordFailure(context.Background(), id, auth.LoginPolicy{LockoutAttempts: 1, LockoutDuration: time.Hour}, time.Now().UTC())
				} else {
					matched, err = accounts.CompleteLogin(context.Background(), observed, time.Now().UTC())
				}
				return err
			})
			switch name {
			case "stale hash":
				if err != nil || matched {
					t.Fatalf("stale credential matched = %v, error = %v", matched, err)
				}
			case "unchanged rows":
				if err != nil || !matched {
					t.Fatalf("matching no-op rejected: %v", err)
				}
			case "increment read":
				if !errors.Is(err, gorm.ErrRecordNotFound) {
					t.Fatal(err)
				}
			default:
				if !errors.Is(err, target) {
					t.Fatal(err)
				}
			}
		})
	}
}

// TestConcurrentLockoutEligibility prevents a failure waiting on another IP's lockout from changing its counters.
func TestConcurrentLockoutEligibility(t *testing.T) {
	db, _ := loginDB(t)
	until := time.Now().UTC().Add(time.Hour)
	if err := db.Model(&loginUser{}).Where("id = 1").Updates(map[string]any{"locked_until": until, "failed_login_attempts": 0}).Error; err != nil {
		t.Fatal(err)
	}
	err := db.Transaction(func(tx *gorm.DB) error {
		locked, err := authgorm.DefaultLocalAccounts(tx).RecordFailure(context.Background(), 1, auth.LoginPolicy{LockoutAttempts: 2, LockoutDuration: time.Hour}, time.Now().UTC())
		if err == nil && !locked {
			return errors.New("concurrent lockout was not observed")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var row loginUser
	if err := db.First(&row, 1).Error; err != nil || row.FailedLoginAttempts != 0 || row.LockedUntil == nil || !row.LockedUntil.Equal(until) {
		t.Fatalf("locked account counters changed: %+v, error = %v", row, err)
	}
}

// resetLockAccounts observes the reset lock boundary while retaining the normal grant implementation.
type resetLockAccounts struct {
	authgorm.GrantAccounts
	beforeLock func()
}

// Lock lets the test start the reset while login holds the account write lock.
func (accounts resetLockAccounts) Lock(ctx context.Context, id int64) (authgorm.GrantAccount, error) {
	accounts.beforeLock()
	return accounts.GrantAccounts.Lock(ctx, id)
}

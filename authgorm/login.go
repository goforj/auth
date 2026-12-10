package authgorm

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/session/gormsession"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// invalidPasswordHash preserves bcrypt work for missing users without accepting a credential.
const invalidPasswordHash = "$2a$10$7EqJtq98hPqEX7fNZaFWoOHi9r4XN0S7MsOoJ162i3A1Q9nX6F6e6"

// LocalAuthentication authenticates credentials with transaction-bound account and session mutations.
type LocalAuthentication struct {
	open            func() (*gorm.DB, error)
	bind            func(*gorm.DB) LocalAccounts
	policy          auth.LoginPolicy
	browserSessions bool
	browserIdle     time.Duration
}

// NewLocalAuthentication binds required storage dependencies without opening or migrating the database.
func NewLocalAuthentication(open func() (*gorm.DB, error), bind func(*gorm.DB) LocalAccounts, policy auth.LoginPolicy) *LocalAuthentication {
	if policy.LockoutAttempts <= 0 {
		policy.LockoutAttempts = 5
	}
	if policy.LockoutDuration <= 0 {
		policy.LockoutDuration = 15 * time.Minute
	}
	if policy.RateLimitAttempts <= 0 {
		policy.RateLimitAttempts = 10
	}
	if policy.RateLimitDuration <= 0 {
		policy.RateLimitDuration = 15 * time.Minute
	}
	if policy.SessionTTL <= 0 {
		policy.SessionTTL = 24 * time.Hour
	}
	if policy.RememberTTL <= 0 {
		policy.RememberTTL = 30 * 24 * time.Hour
	}
	return &LocalAuthentication{open: open, bind: bind, policy: policy}
}

// loginAttempt maps the existing per-login/IP admission tracker. Projects own its migration.
type loginAttempt struct {
	ID             int64  `gorm:"primaryKey"`
	Scope          string `gorm:"uniqueIndex:idx_auth_login_attempts_scope_identifier_ip"`
	Identifier     string `gorm:"uniqueIndex:idx_auth_login_attempts_scope_identifier_ip"`
	IPAddress      string `gorm:"uniqueIndex:idx_auth_login_attempts_scope_identifier_ip"`
	FailedAttempts int
	FirstFailedAt  time.Time
	LastFailedAt   time.Time
	BlockedUntil   *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// TableName preserves the existing throttle storage schema.
func (loginAttempt) TableName() string { return "auth_login_attempts" }

// Authenticate spends bcrypt work outside the transaction and then confirms the observed credential inside it.
// Expected denials commit their failure counters; infrastructure errors roll back all participating writes.
func (login *LocalAuthentication) Authenticate(ctx context.Context, input auth.LoginInput) (auth.LoginResult, error) {
	if err := ctx.Err(); err != nil {
		return auth.LoginResult{}, err
	}
	db, err := login.open()
	if err != nil {
		return auth.LoginResult{}, err
	}
	identifier := strings.ToLower(strings.TrimSpace(input.Login))
	ip := normalizeLoginIP(input.IPAddress)
	now := time.Now().UTC()
	attempt, err := readLoginAttempt(ctx, db, identifier, ip)
	if err != nil {
		return auth.LoginResult{}, err
	}
	if attempt.BlockedUntil != nil && attempt.BlockedUntil.After(now) {
		return auth.LoginResult{}, auth.ErrRateLimited
	}
	observed, err := login.bind(db).ByLogin(ctx, identifier)
	if err != nil && !errors.Is(err, auth.ErrAccountNotFound) {
		return auth.LoginResult{}, err
	}
	passwordMatches := false
	if errors.Is(err, auth.ErrAccountNotFound) {
		_ = bcrypt.CompareHashAndPassword([]byte(invalidPasswordHash), []byte(input.Password))
	} else {
		if observed.LockedUntil != nil && observed.LockedUntil.After(now) {
			return auth.LoginResult{}, auth.ErrAccountLocked
		}
		if !observed.Active {
			return auth.LoginResult{}, auth.ErrInvalidCredentials
		}
		matches := bcrypt.CompareHashAndPassword([]byte(observed.PasswordHash), []byte(input.Password)) == nil
		// Older provider-only accounts store the shared dummy hash used for missing local accounts.
		passwordMatches = matches && hasLocalPassword(observed.PasswordHash)
	}
	var result auth.LoginResult
	var denial error
	err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		now := time.Now().UTC()
		attempt, err := lockLoginAttempt(ctx, tx, identifier, ip, now)
		if err != nil {
			return err
		}
		if attempt.BlockedUntil != nil && attempt.BlockedUntil.After(now) {
			denial = auth.ErrRateLimited
			return nil
		}
		accounts := login.bind(tx)
		current, err := accounts.ByLogin(ctx, identifier)
		if err != nil && !errors.Is(err, auth.ErrAccountNotFound) {
			return err
		}
		found := err == nil
		if found && current.LockedUntil != nil && current.LockedUntil.After(now) {
			denial = auth.ErrAccountLocked
			return nil
		}
		if found && !current.Active {
			denial = auth.ErrInvalidCredentials
			return nil
		}
		if !found || !passwordMatches || current.ID != observed.ID || current.PasswordHash != observed.PasswordHash {
			denial = auth.ErrInvalidCredentials
			if identifier == "" {
				return nil
			}
			limited, err := login.recordAttempt(ctx, tx, &attempt, now)
			if err != nil {
				return err
			}
			if found {
				locked, err := accounts.RecordFailure(ctx, current.ID, login.policy, now)
				if err != nil {
					return err
				}
				if locked {
					denial = auth.ErrAccountLocked
					return nil
				}
			}
			if limited {
				denial = auth.ErrRateLimited
			}
			return nil
		}
		matched, err := accounts.CompleteLogin(ctx, observed, now)
		if err != nil {
			return err
		}
		if !matched {
			denial = auth.ErrInvalidCredentials
			return nil
		}
		ttl := login.policy.SessionTTL
		if input.Remember {
			ttl = login.policy.RememberTTL
		}
		row, refresh, err := login.createSession(ctx, tx, current.ID, ttl, gormsession.Client{UserAgent: strings.TrimSpace(input.UserAgent), IPAddress: ip})
		if err != nil {
			return err
		}
		if identifier != "" {
			if err := tx.WithContext(ctx).Where("scope = ? AND identifier = ? AND ip_address = ?", "login", identifier, ip).Delete(&loginAttempt{}).Error; err != nil {
				return err
			}
		}
		result = auth.LoginResult{AccountID: current.ID, Username: current.Username, Refresh: refresh, ExpiresAt: row.ExpiresAt}
		return nil
	})
	if err != nil {
		return auth.LoginResult{}, err
	}
	if denial != nil {
		return auth.LoginResult{}, denial
	}
	return result, nil
}

// readLoginAttempt preserves the empty-login exception and distinguishes missing trackers from failed reads.
func readLoginAttempt(ctx context.Context, db *gorm.DB, identifier, ip string) (loginAttempt, error) {
	if identifier == "" {
		return loginAttempt{}, nil
	}
	var attempt loginAttempt
	err := db.WithContext(ctx).Where("scope = ? AND identifier = ? AND ip_address = ?", "login", identifier, ip).Take(&attempt).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return loginAttempt{}, nil
	}
	return attempt, err
}

// lockLoginAttempt serializes writers before reading the account, including across distinct App instances.
func lockLoginAttempt(ctx context.Context, tx *gorm.DB, identifier, ip string, now time.Time) (loginAttempt, error) {
	if identifier == "" {
		return loginAttempt{}, nil
	}
	attempt := loginAttempt{Scope: "login", Identifier: identifier, IPAddress: ip, FirstFailedAt: now, LastFailedAt: now}
	err := tx.WithContext(ctx).Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "scope"}, {Name: "identifier"}, {Name: "ip_address"}}, DoUpdates: clause.Assignments(map[string]any{"updated_at": now})}).Create(&attempt).Error
	if err != nil {
		return loginAttempt{}, err
	}
	err = tx.WithContext(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).Where("scope = ? AND identifier = ? AND ip_address = ?", "login", identifier, ip).Take(&attempt).Error
	return attempt, err
}

// recordAttempt retains the legacy reset-on-expired-block rule rather than imposing a sliding window.
func (login *LocalAuthentication) recordAttempt(ctx context.Context, tx *gorm.DB, attempt *loginAttempt, now time.Time) (bool, error) {
	if attempt.BlockedUntil != nil && !attempt.BlockedUntil.After(now) {
		attempt.FailedAttempts = 0
		attempt.BlockedUntil = nil
		attempt.FirstFailedAt = now
	}
	attempt.FailedAttempts++
	attempt.LastFailedAt = now
	if attempt.FailedAttempts >= login.policy.RateLimitAttempts {
		until := now.Add(login.policy.RateLimitDuration)
		attempt.BlockedUntil = &until
	}
	if err := tx.WithContext(ctx).Save(attempt).Error; err != nil {
		return false, err
	}
	return attempt.BlockedUntil != nil && attempt.BlockedUntil.After(now), nil
}

// hasLocalPassword distinguishes real bcrypt credentials from initial provider-only placeholders.
func hasLocalPassword(hash string) bool {
	if hash == invalidPasswordHash {
		return false
	}
	_, err := bcrypt.Cost([]byte(hash))
	return err == nil
}

// normalizeLoginIP retains the original host/port normalization for throttle keys and session metadata.
func normalizeLoginIP(value string) string {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil && host != "" {
		return strings.TrimSpace(host)
	}
	return value
}

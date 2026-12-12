package authgorm

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/goforj/auth"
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
}

// NewLocalAuthentication binds required storage dependencies without opening or migrating the database.
func NewLocalAuthentication(open func() (*gorm.DB, error), bind func(*gorm.DB) LocalAccounts, policy auth.LoginPolicy) *LocalAuthentication {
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
	return login.authenticate(ctx, input, nil)
}

// authenticate preserves the typed GORM profile callback while the core owns the login flow.
func (login *LocalAuthentication) authenticate(ctx context.Context, input auth.LoginInput, prepare func(*gorm.DB, auth.LoginResult) error) (auth.LoginResult, error) {
	if err := ctx.Err(); err != nil {
		return auth.LoginResult{}, err
	}
	db, err := login.open()
	if err != nil {
		return auth.LoginResult{}, err
	}
	store := &Store{db: db, bind: login.bind, browser: login.browserSessions}
	service := auth.New(store).WithPolicy(login.policy)
	if prepare == nil {
		return service.Authenticate(ctx, input)
	}
	return service.AuthenticatePrepared(ctx, input, func(tx auth.LoginTx, result auth.LoginResult) error { return prepare(tx.(*loginTx).db, result) })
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

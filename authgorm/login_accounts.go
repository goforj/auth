package authgorm

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/goforj/auth"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// LocalAccounts maps local authentication onto the Project's account schema.
// A binding must use its supplied handle for every operation, including the active transaction.
type LocalAccounts interface {
	// ByLogin maps a missing account to auth.ErrAccountNotFound and preserves infrastructure errors.
	ByLogin(context.Context, string) (auth.Credential, error)
	// RecordFailure atomically increments an eligible account's current counter and reports lockout.
	// It must preserve counters when a competing transaction has already locked or disabled the account.
	RecordFailure(context.Context, int64, auth.LoginPolicy, time.Time) (bool, error)
	// CompleteLogin acquires the account write lock, guards the observed hash and current eligibility,
	// then clears lockout and updates login timestamps without touching Project-owned fields.
	CompleteLogin(context.Context, auth.Credential, time.Time) (bool, error)
}

// DefaultLocalAccounts binds targeted auth reads and writes to the stock users schema.
func DefaultLocalAccounts(db *gorm.DB) LocalAccounts { return &localAccounts{db: db} }

// localAccounts retains the operation's handle rather than opening a connection outside its transaction.
type localAccounts struct{ db *gorm.DB }

// localAccount reads only credential, eligibility, and lockout columns from the Project's model.
type localAccount struct {
	ID                  int64
	Username            string
	PasswordHash        string
	Active              bool
	FailedLoginAttempts int
	LockedUntil         *time.Time
}

// TableName preserves the stock account table independently of the Project's Go model.
func (localAccount) TableName() string { return "users" }

// credential keeps persistence types out of the portable authentication result.
func (row localAccount) credential() auth.Credential {
	return auth.Credential{ID: row.ID, Username: row.Username, PasswordHash: row.PasswordHash, Active: row.Active, FailedLoginAttempts: row.FailedLoginAttempts, LockedUntil: row.LockedUntil}
}

// ByLogin preserves the existing case-insensitive username-or-email lookup.
func (accounts *localAccounts) ByLogin(ctx context.Context, login string) (auth.Credential, error) {
	login = strings.ToLower(strings.TrimSpace(login))
	if login == "" {
		return auth.Credential{}, auth.ErrAccountNotFound
	}
	var row localAccount
	err := accounts.db.WithContext(ctx).Where("LOWER(username) = ? OR LOWER(email) = ?", login, login).Order("id").Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return auth.Credential{}, auth.ErrAccountNotFound
	}
	return row.credential(), err
}

// RecordFailure increments under the account write lock so different IPs cannot lose failures.
// The locking read observes the increment even under MySQL's repeatable-read isolation.
func (accounts *localAccounts) RecordFailure(ctx context.Context, id int64, policy auth.LoginPolicy, now time.Time) (bool, error) {
	query := accounts.db.WithContext(ctx).Model(&localAccount{}).
		Where("id = ? AND active = ? AND (locked_until IS NULL OR locked_until <= ?)", id, true, now)
	if err := query.Updates(map[string]any{"failed_login_attempts": gorm.Expr("failed_login_attempts + 1"), "updated_at": now}).Error; err != nil {
		return false, err
	}
	var row localAccount
	if err := accounts.db.WithContext(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).First(&row, id).Error; err != nil {
		return false, err
	}
	if row.FailedLoginAttempts >= policy.LockoutAttempts {
		until := now.Add(policy.LockoutDuration)
		if err := query.Updates(map[string]any{"failed_login_attempts": 0, "locked_until": until, "updated_at": now}).Error; err != nil {
			return false, err
		}
		return true, nil
	}
	return row.LockedUntil != nil && row.LockedUntil.After(now), nil
}

// CompleteLogin guards the observed password and current eligibility while acquiring the account write lock.
// A reset either commits first and defeats this guard, or follows this transaction and revokes its session.
func (accounts *localAccounts) CompleteLogin(ctx context.Context, observed auth.Credential, now time.Time) (bool, error) {
	query := accounts.db.WithContext(ctx).Model(&localAccount{}).Where("id = ? AND password_hash = ? AND active = ? AND (locked_until IS NULL OR locked_until <= ?)", observed.ID, observed.PasswordHash, true, now)
	result := query.Updates(map[string]any{"failed_login_attempts": 0, "locked_until": nil, "last_login_at": now, "last_seen_at": now, "updated_at": now})
	if result.Error != nil {
		return false, result.Error
	}
	if result.RowsAffected == 1 {
		return true, nil
	}
	// MySQL may report no changed rows when two successful logins share stored timestamp precision.
	var row localAccount
	err := query.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	return err == nil, err
}

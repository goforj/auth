package authgorm

import (
	"context"
	"time"

	"gorm.io/gorm"
)

// GrantAccount is the authoritative recovery state read inside an account transaction.
type GrantAccount struct {
	ID              int64
	Email           string
	PasswordHash    string `json:"-"`
	Active          bool
	EmailVerifiedAt *time.Time
}

// GrantAccounts binds recovery operations to a Project's account schema.
// Lock must serialize with login's guarded account update before any grant or session writes.
// ByLogin and Lock return auth.ErrAccountNotFound or gorm.ErrRecordNotFound for missing accounts.
// All methods must use the transaction supplied to the binding and preserve unrelated domain fields.
type GrantAccounts interface {
	ByLogin(context.Context, string) (GrantAccount, error)
	Lock(context.Context, int64) (GrantAccount, error)
	SetPassword(context.Context, int64, string, time.Time) error
	SetEmail(context.Context, int64, string, time.Time) error
	VerifyEmail(context.Context, int64, string, time.Time) error
}

// DefaultGrantAccounts binds targeted recovery writes to the existing users columns.
func DefaultGrantAccounts(tx *gorm.DB) GrantAccounts { return stockGrantAccounts{tx} }

// stockGrantAccounts limits writes to authentication fields owned by the module.
type stockGrantAccounts struct{ tx *gorm.DB }

// ByLogin resolves the existing normalized username or recovery address without changing state.
func (accounts stockGrantAccounts) ByLogin(ctx context.Context, login string) (GrantAccount, error) {
	var row GrantAccount
	err := accounts.tx.WithContext(ctx).Table("users").
		Select("id, email, password_hash, active, email_verified_at").
		Where("LOWER(username) = ? OR LOWER(email) = ?", login, login).Take(&row).Error
	return row, err
}

// Lock reserves the account write before reads so SQLite does not need to upgrade a stale read snapshot.
func (accounts stockGrantAccounts) Lock(ctx context.Context, id int64) (GrantAccount, error) {
	if err := accounts.tx.WithContext(ctx).Table("users").Where("id = ?", id).
		UpdateColumn("id", gorm.Expr("id")).Error; err != nil {
		return GrantAccount{}, err
	}
	var row GrantAccount
	err := accounts.tx.WithContext(ctx).Table("users").
		Select("id, email, password_hash, active, email_verified_at").Where("id = ?", id).Take(&row).Error
	return row, err
}

// SetPassword clears local lockout state while preserving all Project-owned fields.
func (accounts stockGrantAccounts) SetPassword(ctx context.Context, id int64, hash string, now time.Time) error {
	return accounts.tx.WithContext(ctx).Table("users").Where("id = ?", id).Updates(map[string]any{
		"password_hash": hash, "failed_login_attempts": 0, "locked_until": nil,
		"last_seen_at": now, "updated_at": now,
	}).Error
}

// SetEmail makes a replacement address unverified as part of the same recovery transaction.
func (accounts stockGrantAccounts) SetEmail(ctx context.Context, id int64, email string, now time.Time) error {
	return accounts.tx.WithContext(ctx).Table("users").Where("id = ?", id).Updates(map[string]any{
		"email": email, "email_verified_at": nil, "updated_at": now,
	}).Error
}

// VerifyEmail updates only the address that the transaction has already locked and matched.
func (accounts stockGrantAccounts) VerifyEmail(ctx context.Context, id int64, email string, now time.Time) error {
	return accounts.tx.WithContext(ctx).Table("users").Where("id = ? AND email = ?", id, email).
		Updates(map[string]any{"email_verified_at": now, "last_seen_at": now, "updated_at": now}).Error
}

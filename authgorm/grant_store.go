package authgorm

import (
	"context"
	"errors"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/internal/owners"
	"gorm.io/gorm"
)

// GrantStore binds the Project recovery schema to GORM.
type GrantStore struct {
	open      func() (*gorm.DB, error)
	directory func(*gorm.DB) auth.Accounts
	bind      func(*gorm.DB) GrantAccounts
}

// Grants keeps the login directory's eligibility rule when binding recovery fields.
func (s *Store) Grants() GrantStore {
	return GrantStore{open: func() (*gorm.DB, error) { return s.db, nil }, bind: DefaultGrantAccounts, directory: s.directory}
}

// WithAccounts maps recovery to Project-owned fields.
func (s GrantStore) WithAccounts(bind func(*gorm.DB) GrantAccounts) GrantStore {
	s.bind = bind
	return s
}

// accountLookupError translates only missing rows while retaining operational errors.
func accountLookupError(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return auth.ErrAccountNotFound
	}
	return err
}

// ByLogin resolves a recovery recipient before opening the write transaction.
func (s GrantStore) ByLogin(ctx context.Context, login string) (auth.GrantAccount, error) {
	db, err := s.open()
	if err != nil {
		return auth.GrantAccount{}, err
	}
	a, err := s.bind(db).ByLogin(ctx, login)
	return a, accountLookupError(err)
}

// grantTable limits table selection to the two established grant purposes.
func grantTable(kind auth.GrantKind) string {
	if kind == auth.PasswordReset {
		return "auth_password_resets"
	}
	return "auth_email_verifications"
}

// FindGrant filters expired links before password hashing.
func (s GrantStore) FindGrant(ctx context.Context, kind auth.GrantKind, digest string, now time.Time) (auth.Grant, error) {
	db, err := s.open()
	if err != nil {
		return auth.Grant{}, err
	}
	var row auth.Grant
	err = db.WithContext(ctx).Table(grantTable(kind)).Where("token_hash=? AND used_at IS NULL AND expires_at>?", digest, now).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		err = auth.ErrInvalidGrant
	}
	return row, err
}

// WithinGrants commits all account, session and grant changes together.
func (s GrantStore) WithinGrants(ctx context.Context, work func(auth.GrantTx) error) error {
	db, err := s.open()
	if err != nil {
		return err
	}
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error { return work(s.BindTx(ctx, tx)) })
}

// grantTx shares the same account lock with credential changes.
type grantTx struct {
	GrantAccounts
	db        *gorm.DB
	directory auth.Accounts
}

// BindTx lets Project profile changes share a transaction with grant invalidation.
func (s GrantStore) BindTx(ctx context.Context, tx *gorm.DB) auth.GrantTx {
	db := tx.WithContext(ctx)
	t := grantTx{GrantAccounts: s.bind(db), db: db}
	if s.directory != nil {
		t.directory = s.directory(db)
	}
	return t
}

// Lock normalizes missing accounts from legacy GORM bindings.
func (t grantTx) Lock(ctx context.Context, id int64) (auth.GrantAccount, error) {
	a, err := t.GrantAccounts.Lock(ctx, id)
	if err != nil {
		return auth.GrantAccount{}, accountLookupError(err)
	}
	a.Active, err = owners.Eligible(ctx, t.directory, id, a.Active)
	return a, err
}

// RecentGrant counts only usable grants inside the resend interval.
func (t grantTx) RecentGrant(k auth.GrantKind, id int64, since, now time.Time) (bool, error) {
	var n int64
	err := t.db.Table(grantTable(k)).Where("user_id=? AND used_at IS NULL AND expires_at>? AND created_at>?", id, now, since).Count(&n).Error
	return n > 0, err
}

// InvalidateGrants preserves prior use timestamps.
func (t grantTx) InvalidateGrants(k auth.GrantKind, id int64, now time.Time) error {
	return t.db.Table(grantTable(k)).Where("user_id=? AND used_at IS NULL", id).Updates(map[string]any{"used_at": now, "updated_at": now}).Error
}

// InsertGrant writes only digest metadata and the applicable bindings.
func (t grantTx) InsertGrant(k auth.GrantKind, g auth.Grant) error {
	fields := map[string]any{"user_id": g.UserID, "token_hash": g.TokenHash, "issued_email": g.IssuedEmail, "expires_at": g.ExpiresAt, "user_agent": g.UserAgent, "ip_address": g.IPAddress, "created_at": g.CreatedAt, "updated_at": g.CreatedAt}
	if k == auth.PasswordReset {
		fields["credential_fingerprint"] = g.CredentialFingerprint
	}
	return t.db.Table(grantTable(k)).Create(fields).Error
}

// ClaimGrant conditionally consumes one still-bound link under the account lock.
func (t grantTx) ClaimGrant(k auth.GrantKind, g auth.Grant, now time.Time) error {
	q := t.db.Table(grantTable(k)).Where("id=? AND user_id=? AND token_hash=? AND issued_email=? AND used_at IS NULL AND expires_at>?", g.ID, g.UserID, g.TokenHash, g.IssuedEmail, now)
	if k == auth.PasswordReset {
		q = q.Where("credential_fingerprint=?", g.CredentialFingerprint)
	}
	result := q.Updates(map[string]any{"used_at": now, "updated_at": now})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return auth.ErrInvalidGrant
	}
	return nil
}

// OwnsSession rejects unrelated and expired sessions before changing a password.
func (t grantTx) OwnsSession(id int64, sid string, now time.Time) (bool, error) {
	var n int64
	err := t.db.Table("auth_sessions").Where("id=? AND user_id=? AND revoked_at IS NULL AND expires_at>?", sid, id, now).Count(&n).Error
	return n == 1, err
}

// RevokeSessions optionally preserves the authenticated caller's session.
func (t grantTx) RevokeSessions(id int64, keep string, now time.Time) error {
	q := t.db.Table("auth_sessions").Where("user_id=? AND revoked_at IS NULL", id)
	if keep != "" {
		q = q.Where("id<>?", keep)
	}
	return q.Updates(map[string]any{"revoked_at": now, "updated_at": now}).Error
}

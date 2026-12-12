package authgorm

import (
	"context"
	"errors"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/internal/owners"
	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Store binds local login to a Project's GORM connection and account factory.
type Store struct {
	db        *gorm.DB
	bind      func(*gorm.DB) LocalAccounts
	directory func(*gorm.DB) auth.Accounts
	lifetime  bool
	browser   bool
}

// New selects the stock schema with the browser and lifetime migrations applied.
func New(db *gorm.DB) *Store {
	return &Store{db: db, bind: DefaultLocalAccounts, browser: true, lifetime: true}
}

// Enrollment keeps the Project's typed registration callback on the same database.
func (s *Store) Enrollment(policy auth.PasswordPolicy) *Enrollment {
	return NewEnrollment(func() (*gorm.DB, error) { return s.db, nil }, policy)
}

// WithAccounts shares Project login and session eligibility with derived grants and provider stores.
func (s Store) WithAccounts(bind func(*gorm.DB) auth.Accounts) *Store {
	s.directory = bind
	s.bind = func(db *gorm.DB) LocalAccounts { return owners.Guard{Accounts: bind(db)} }
	return &s
}

// DefaultAccounts supplies the stock operations for decorators that override one method.
func DefaultAccounts(db *gorm.DB) auth.Accounts { return &localAccounts{db: db} }

// SessionOwner reserves the account during login and refresh so suspension serializes with both writes.
func (a *localAccounts) SessionOwner(ctx context.Context, id int64, lock bool) (auth.SessionOwner, error) {
	var owner auth.SessionOwner
	q := a.db.WithContext(ctx).Table("users").Select("id,username").Where("id=? AND active=?", id, true)
	if lock {
		q = q.Clauses(clause.Locking{Strength: "UPDATE"})
	}
	err := q.Take(&owner).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		err = auth.ErrAccountNotFound
	}
	return owner, err
}

// ByLogin observes the credential without holding a transaction during verification.
func (s *Store) ByLogin(ctx context.Context, name string) (auth.Credential, error) {
	return s.bind(s.db).ByLogin(ctx, name)
}

// BlockedUntil avoids hashing during a current throttle.
func (s *Store) BlockedUntil(ctx context.Context, name, ip string) (time.Time, error) {
	a, err := readLoginAttempt(ctx, s.db, name, ip)
	if a.BlockedUntil == nil {
		return time.Time{}, err
	}
	return *a.BlockedUntil, err
}

// WithinLogin binds account and session writes to the same connection.
func (s *Store) WithinLogin(ctx context.Context, work func(auth.LoginTx) error) error {
	return s.db.WithContext(ctx).Transaction(func(db *gorm.DB) error {
		return work(&loginTx{LocalAccounts: s.bind(db), db: db, browser: s.browser, lifetime: s.lifetime})
	})
}

// loginTx keeps the concrete transaction available for Project account adapters.
type loginTx struct {
	LocalAccounts
	db       *gorm.DB
	lifetime bool
	browser  bool
	attempt  loginAttempt
}

// LockAttempt retains the row identity locally for the following write.
func (t *loginTx) LockAttempt(ctx context.Context, name, ip string, now time.Time) (auth.Attempt, error) {
	a, err := lockLoginAttempt(ctx, t.db, name, ip, now)
	t.attempt = a
	return auth.Attempt{Identifier: name, IPAddress: ip, FailedAttempts: a.FailedAttempts, FirstFailedAt: a.FirstFailedAt, LastFailedAt: a.LastFailedAt, BlockedUntil: a.BlockedUntil}, err
}

// SaveAttempt persists the core's window and counter under the acquired lock.
func (t *loginTx) SaveAttempt(ctx context.Context, a auth.Attempt) error {
	t.attempt.FailedAttempts, t.attempt.BlockedUntil = a.FailedAttempts, a.BlockedUntil
	t.attempt.FirstFailedAt, t.attempt.LastFailedAt = a.FirstFailedAt, a.LastFailedAt
	return t.db.WithContext(ctx).Save(&t.attempt).Error
}

// ClearAttempt removes only the successful login and peer combination.
func (t *loginTx) ClearAttempt(ctx context.Context, name, ip string) error {
	return t.db.WithContext(ctx).Where("scope = ? AND identifier = ? AND ip_address = ?", "login", name, ip).Delete(&loginAttempt{}).Error
}

// InsertSession preserves legacy Projects without the optional browser columns.
func (t *loginTx) InsertSession(ctx context.Context, s auth.LoginSession) error {
	row := gormsession.Record{ID: s.SessionID, UserID: s.AccountID, RefreshTokenHash: s.Digest, CreatedAt: s.CreatedAt, UpdatedAt: s.CreatedAt, LastSeenAt: &s.CreatedAt, ExpiresAt: s.ExpiresAt, UserAgent: s.Client.UserAgent, IPAddress: s.Client.IPAddress}
	db := t.db.WithContext(ctx)
	if err := db.Create(&row).Error; err != nil || !t.browser {
		return err
	}
	metadata := map[string]any{"browser_refresh_expires_at": s.ExpiresAt, "browser_refresh_token_hash": s.Digest}
	if t.lifetime {
		metadata["absolute_expires_at"] = s.AbsoluteExpiresAt
		metadata["idle_timeout_ns"] = int64(s.IdleTimeout)
	}
	result := db.Model(&gormsession.Record{}).Where("id=? AND refresh_token_hash=?", s.SessionID, s.Digest).Updates(metadata)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return gormsession.ErrInactive
	}
	return nil
}

// ActiveSession retains the stock single-query path and delegates custom eligibility to the Project.
func (s *Store) ActiveSession(ctx context.Context, id string, now time.Time) (auth.ActiveSession, error) {
	var row struct {
		SessionID         string
		AccountID         int64
		Username, Digest  string
		ExpiresAt         time.Time
		AbsoluteExpiresAt *time.Time
		IdleTimeout       time.Duration
	}
	q := s.db.WithContext(ctx).Table("auth_sessions AS s").Where("s.id=? AND s.revoked_at IS NULL AND s.expires_at>?", id, now)
	fields := "s.id AS session_id,s.user_id AS account_id,s.refresh_token_hash AS digest,s.expires_at,s.absolute_expires_at,s.idle_timeout_ns AS idle_timeout"
	if s.directory == nil {
		q = q.Joins("JOIN users u ON u.id=s.user_id AND u.active=?", true)
		fields += ",u.username"
	}
	err := q.Select(fields).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return auth.ActiveSession{}, auth.ErrBrowserUnauthorized
	}
	if err != nil {
		return auth.ActiveSession{}, err
	}
	if s.directory != nil {
		owner, err := owners.Lookup(ctx, s.directory(s.db), row.AccountID, false)
		if err != nil {
			return auth.ActiveSession{}, err
		}
		row.Username = owner.Username
	}
	return auth.ActiveSession{Principal: auth.Principal{AccountID: row.AccountID, SessionID: row.SessionID}, Username: row.Username, Digest: row.Digest, ExpiresAt: row.ExpiresAt, AbsoluteExpiresAt: row.AbsoluteExpiresAt, IdleTimeout: row.IdleTimeout}, nil
}

// RotateDigest locks the account before the session so a rename or suspension invalidates a pending refresh.
func (s *Store) RotateDigest(ctx context.Context, a auth.ActiveSession, next string, deadline time.Time, client session.Client) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// SQLite ignores FOR UPDATE. Reserve the writer before the directory takes a read snapshot.
		if tx.Dialector.Name() == "sqlite" {
			if err := tx.Exec("UPDATE auth_sessions SET id=id WHERE 1=0").Error; err != nil {
				return err
			}
		}
		bind := s.directory
		if bind == nil {
			bind = DefaultAccounts
		}
		owner, err := owners.Lookup(ctx, bind(tx), a.AccountID, true)
		if err != nil {
			return err
		}
		if owner.Username != a.Username {
			return auth.ErrBrowserUnauthorized
		}
		return s.rotate(ctx, tx, a, next, deadline, client)
	})
}

// rotate guards the digest even when a concurrent logout happens during signing.
func (s *Store) rotate(ctx context.Context, db *gorm.DB, a auth.ActiveSession, next string, deadline time.Time, client session.Client) error {
	now := time.Now().UTC()
	q := db.WithContext(ctx).Model(&gormsession.Record{}).
		Where("id=? AND user_id=? AND refresh_token_hash=? AND revoked_at IS NULL AND expires_at>?", a.SessionID, a.AccountID, a.Digest, now).
		Where("expires_at=? AND idle_timeout_ns=?", a.ExpiresAt, int64(a.IdleTimeout)).
		Where(map[string]any{"absolute_expires_at": a.AbsoluteExpiresAt})

	q = q.Updates(map[string]any{"expires_at": deadline, "browser_refresh_expires_at": deadline, "refresh_token_hash": next, "browser_refresh_token_hash": next, "refresh_rotated_at": now, "last_seen_at": now, "updated_at": now, "user_agent": client.UserAgent, "ip_address": client.IPAddress})
	if q.Error != nil {
		return q.Error
	}
	if q.RowsAffected != 1 {
		return auth.ErrBrowserUnauthorized
	}
	// The update may have waited behind another writer past the previous idle deadline.
	return owners.CheckRotation(a, deadline, time.Now().UTC())
}

// Revoke delegates the account-bound write to the existing session store.
func (s *Store) Revoke(ctx context.Context, id int64, sid string) error {
	return gormsession.New(func() (*gorm.DB, error) { return s.db, nil }, 0).Revoke(ctx, id, sid)
}

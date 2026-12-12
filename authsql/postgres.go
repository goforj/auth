// Package authsql binds the authentication workflow to a Project-owned database/sql pool.
package authsql

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/internal/owners"
	"github.com/goforj/auth/session"
)

// Executor lets account mappings use either the initial pool or the active transaction.
type Executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// Store binds account workflows to a caller-owned PostgreSQL pool.
type Store struct {
	db     *sql.DB
	bind   func(Executor) auth.Accounts
	custom bool
}

// Postgres expects the stock users, login attempts and session tables with the browser and lifetime migrations.
func Postgres(db *sql.DB) *Store { return &Store{db: db, bind: DefaultAccounts} }

// WithAccounts shares Project login and session eligibility with derived grants and provider stores.
func (s Store) WithAccounts(bind func(Executor) auth.Accounts) *Store {
	s.bind = bind
	s.custom = true
	return &s
}

// DefaultAccounts provides the stock operations for decorators that override one method.
func DefaultAccounts(db Executor) auth.Accounts { return accounts{db} }

// accounts reads and updates only credential and activity columns.
type accounts struct{ db Executor }

// SessionOwner reserves the account during login and refresh so suspension serializes with both writes.
func (a accounts) SessionOwner(ctx context.Context, id int64, lock bool) (auth.SessionOwner, error) {
	query := "SELECT id,username FROM users WHERE id=$1 AND active"
	if lock {
		query += " FOR UPDATE"
	}
	var owner auth.SessionOwner
	err := a.db.QueryRowContext(ctx, query, id).Scan(&owner.ID, &owner.Username)
	if errors.Is(err, sql.ErrNoRows) {
		err = auth.ErrAccountNotFound
	}
	return owner, err
}

// ByLogin observes the same account ordering as the GORM adapter.
func (a accounts) ByLogin(ctx context.Context, name string) (auth.Credential, error) {
	if name == "" {
		return auth.Credential{}, auth.ErrAccountNotFound
	}
	var c auth.Credential
	err := a.db.QueryRowContext(ctx, `SELECT id,username,password_hash,active,failed_login_attempts,locked_until
 FROM users WHERE lower(username)=$1 OR lower(email)=$1 ORDER BY id LIMIT 1`, name).Scan(&c.ID, &c.Username, &c.PasswordHash, &c.Active, &c.FailedLoginAttempts, &c.LockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		err = auth.ErrAccountNotFound
	}
	return c, err
}

// CompleteLogin acquires the write lock only if the observed account remains eligible.
func (a accounts) CompleteLogin(ctx context.Context, c auth.Credential, now time.Time) (bool, error) {
	result, err := a.db.ExecContext(ctx, `UPDATE users SET failed_login_attempts=0,locked_until=NULL,last_login_at=$3,last_seen_at=$3,updated_at=$3
 WHERE id=$1 AND password_hash=$2 AND active AND (locked_until IS NULL OR locked_until<=$3)`, c.ID, c.PasswordHash, now)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

// RecordFailure serializes increments for the same account across independent client addresses.
func (a accounts) RecordFailure(ctx context.Context, id int64, p auth.LoginPolicy, now time.Time) (bool, error) {
	var locked bool
	err := a.db.QueryRowContext(ctx, `UPDATE users SET
 failed_login_attempts=CASE WHEN failed_login_attempts+1 >= $2 THEN 0 ELSE failed_login_attempts+1 END,
 locked_until=CASE WHEN failed_login_attempts+1 >= $2 THEN $3::timestamptz ELSE NULL END, updated_at=$4
 WHERE id=$1 AND active AND (locked_until IS NULL OR locked_until<=$4) RETURNING locked_until IS NOT NULL`, id, p.LockoutAttempts, now.Add(p.LockoutDuration), now).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		err = a.db.QueryRowContext(ctx, "SELECT COALESCE(locked_until>$2,false) FROM users WHERE id=$1", id, now).Scan(&locked)
	}
	return locked, err
}

// ByLogin resolves a credential outside the write transaction.
func (s *Store) ByLogin(ctx context.Context, name string) (auth.Credential, error) {
	return s.bind(s.db).ByLogin(ctx, name)
}

// BlockedUntil keeps throttled requests out of password verification.
func (s *Store) BlockedUntil(ctx context.Context, name, ip string) (time.Time, error) {
	var until sql.NullTime
	err := s.db.QueryRowContext(ctx, "SELECT blocked_until FROM auth_login_attempts WHERE scope='login' AND identifier=$1 AND ip_address=$2", name, ip).Scan(&until)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	return until.Time, err
}

// Tx provides transaction-bound queries without handing commit or rollback to adapters.
type Tx struct {
	tx        *sql.Tx
	directory auth.Accounts
}

// ExecContext runs a participating write before the store commits.
func (t *Tx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return t.tx.ExecContext(ctx, query, args...)
}

// QueryContext reads a result set on the reserved connection.
func (t *Tx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return t.tx.QueryContext(ctx, query, args...)
}

// QueryRowContext reads one row on the reserved connection.
func (t *Tx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return t.tx.QueryRowContext(ctx, query, args...)
}

// WithinTx supplies the configured account directory to a participating workflow.
func (s *Store) WithinTx(ctx context.Context, work func(*Tx) error) error {
	return transaction(ctx, s.db, func(tx *sql.Tx) error { return work(s.bindTx(tx)) })
}

// bindTx preserves the stock single-query path when no custom directory is configured.
func (s *Store) bindTx(tx *sql.Tx) *Tx {
	t := &Tx{tx: tx}
	if s.custom {
		t.directory = s.bind(t)
	}
	return t
}

// Eligible applies the Project's SessionOwner rule after the workflow has locked the account.
func (t *Tx) Eligible(ctx context.Context, id int64, active bool) (bool, error) {
	return owners.Eligible(ctx, t.directory, id, active)
}

// WithinLogin applies the same transaction boundary to local password login.
func (s *Store) WithinLogin(ctx context.Context, work func(auth.LoginTx) error) error {
	return s.WithinTx(ctx, func(tx *Tx) error {
		var accounts auth.LoginAccounts
		if s.custom {
			accounts = owners.Guard{Accounts: tx.directory}
		} else {
			accounts = DefaultAccounts(tx)
		}
		return work(&loginTx{accounts, tx})
	})
}

// loginTx keeps the Project password operations on the session transaction.
type loginTx struct {
	auth.LoginAccounts
	*Tx
}

// LockAttempt uses the unique login/IP key to serialize both new and existing trackers.
func (t *loginTx) LockAttempt(ctx context.Context, name, ip string, now time.Time) (auth.Attempt, error) {
	a := auth.Attempt{Identifier: name, IPAddress: ip}
	err := t.QueryRowContext(ctx, `INSERT INTO auth_login_attempts(scope,identifier,ip_address,first_failed_at,last_failed_at,created_at,updated_at)
 VALUES('login',$1,$2,$3,$3,$3,$3)
 ON CONFLICT(scope,identifier,ip_address) DO UPDATE SET updated_at=EXCLUDED.updated_at
 RETURNING failed_attempts,first_failed_at,last_failed_at,blocked_until`, name, ip, now).Scan(&a.FailedAttempts, &a.FirstFailedAt, &a.LastFailedAt, &a.BlockedUntil)
	return a, err
}

// SaveAttempt updates only the locked login and address.
func (t *loginTx) SaveAttempt(ctx context.Context, a auth.Attempt) error {
	_, err := t.ExecContext(ctx, `UPDATE auth_login_attempts SET failed_attempts=$3,first_failed_at=$4,last_failed_at=$5,blocked_until=$6,updated_at=$5
 WHERE scope='login' AND identifier=$1 AND ip_address=$2`, a.Identifier, a.IPAddress, a.FailedAttempts, a.FirstFailedAt, a.LastFailedAt, a.BlockedUntil)
	return err
}

// ClearAttempt removes the tracker on successful login.
func (t *loginTx) ClearAttempt(ctx context.Context, name, ip string) error {
	_, err := t.ExecContext(ctx, "DELETE FROM auth_login_attempts WHERE scope='login' AND identifier=$1 AND ip_address=$2", name, ip)
	return err
}

// InsertSession writes initial browser metadata and the digest in a single insert.
func (t *Tx) InsertSession(ctx context.Context, s auth.LoginSession) error {
	_, err := t.ExecContext(ctx, `INSERT INTO auth_sessions(id,user_id,refresh_token_hash,expires_at,last_seen_at,user_agent,ip_address,created_at,updated_at,browser_refresh_expires_at,browser_refresh_token_hash,absolute_expires_at,idle_timeout_ns)
 VALUES($1,$2,$3,$4,$5,$6,$7,$5,$5,$4,$3,$8,$9)`, s.SessionID, s.AccountID, s.Digest, s.ExpiresAt, s.CreatedAt, s.Client.UserAgent, s.Client.IPAddress, s.AbsoluteExpiresAt, int64(s.IdleTimeout))
	return err
}

// ActiveSession keeps stock reads to one query and resolves custom schemas through their binding.
func (s *Store) ActiveSession(ctx context.Context, id string, now time.Time) (auth.ActiveSession, error) {
	var a auth.ActiveSession
	var err error
	if s.custom {
		err = s.db.QueryRowContext(ctx, "SELECT id,user_id,refresh_token_hash,expires_at,absolute_expires_at,idle_timeout_ns FROM auth_sessions WHERE id=$1 AND revoked_at IS NULL AND expires_at>$2", id, now).Scan(&a.SessionID, &a.AccountID, &a.Digest, &a.ExpiresAt, &a.AbsoluteExpiresAt, &a.IdleTimeout)
	} else {
		err = s.db.QueryRowContext(ctx, `SELECT s.id,s.user_id,u.username,s.refresh_token_hash,s.expires_at,s.absolute_expires_at,s.idle_timeout_ns
 FROM auth_sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1 AND u.active AND s.revoked_at IS NULL AND s.expires_at>$2`, id, now).Scan(&a.SessionID, &a.AccountID, &a.Username, &a.Digest, &a.ExpiresAt, &a.AbsoluteExpiresAt, &a.IdleTimeout)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return auth.ActiveSession{}, auth.ErrBrowserUnauthorized
	}
	if err != nil {
		return auth.ActiveSession{}, err
	}
	if s.custom {
		owner, err := owners.Lookup(ctx, s.bind(s.db), a.AccountID, false)
		if err != nil {
			return auth.ActiveSession{}, err
		}
		a.Username = owner.Username
	}
	return a, nil
}

// RotateDigest locks the account before the session so a rename or suspension invalidates a pending refresh.
func (s *Store) RotateDigest(ctx context.Context, a auth.ActiveSession, next string, deadline time.Time, client session.Client) error {
	return s.WithinTx(ctx, func(tx *Tx) error {
		directory := tx.directory
		if !s.custom {
			directory = DefaultAccounts(tx)
		}
		owner, err := owners.Lookup(ctx, directory, a.AccountID, true)
		if err != nil {
			return err
		}
		if owner.Username != a.Username {
			return auth.ErrBrowserUnauthorized
		}
		return s.rotate(ctx, tx, a, next, deadline, client)
	})
}

// rotate preserves the single-use digest check while the account lock is held.
func (s *Store) rotate(ctx context.Context, db Executor, a auth.ActiveSession, next string, deadline time.Time, client session.Client) error {
	now := time.Now().UTC()
	query := `UPDATE auth_sessions SET refresh_token_hash=$1,browser_refresh_token_hash=$1,expires_at=$8,browser_refresh_expires_at=$8,
 refresh_rotated_at=$2,last_seen_at=$2,updated_at=$2,user_agent=$3,ip_address=$4
 WHERE id=$5 AND user_id=$6 AND refresh_token_hash=$7 AND revoked_at IS NULL AND expires_at>$2
 AND expires_at=$9 AND idle_timeout_ns=$10 AND absolute_expires_at IS NOT DISTINCT FROM $11`

	result, err := db.ExecContext(ctx, query, next, now, client.UserAgent, client.IPAddress, a.SessionID, a.AccountID, a.Digest, deadline, a.ExpiresAt, int64(a.IdleTimeout), a.AbsoluteExpiresAt)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return auth.ErrBrowserUnauthorized
	}
	// The update may have waited behind another writer past the previous idle deadline.
	return owners.CheckRotation(a, deadline, time.Now().UTC())
}

// Revoke checks ownership even when a caller supplies a session identifier directly.
func (s *Store) Revoke(ctx context.Context, id int64, sid string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE auth_sessions SET revoked_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP,last_seen_at=CURRENT_TIMESTAMP WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL", sid, id)
	return err
}

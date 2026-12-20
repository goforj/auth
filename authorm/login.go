package authorm

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authorm/internal/account"
	"github.com/goforj/auth/authorm/internal/records"
	"github.com/goforj/auth/internal/owners"
	"github.com/goforj/auth/session/ormsession"
	"goforj.dev/orm"
)

// directory isolates the default credential mapping from Project policy.
type directory struct{ s Store }

// SessionOwner rechecks eligibility inside the transaction when a write is pending.
func (d directory) SessionOwner(ctx context.Context, id int64, lock bool) (auth.SessionOwner, error) {
	var u account.User
	var err error
	if lock {
		u, err = d.s.locked(ctx, id)
	} else {
		u, err = d.s.db.Query[account.User]().ByID(ctx, id)
	}
	if errors.Is(err, sql.ErrNoRows) || err == nil && !u.Active {
		err = auth.ErrAccountNotFound
	}
	return auth.SessionOwner{ID: u.ID, Username: u.Username}, err
}

// ByLogin reads credentials before expensive password verification.
func (d directory) ByLogin(ctx context.Context, name string) (auth.Credential, error) {
	u, err := d.s.lookup(ctx, name, false)
	return auth.Credential{
		ID:                  u.ID,
		Username:            u.Username,
		PasswordHash:        u.PasswordHash,
		Active:              u.Active,
		FailedLoginAttempts: u.FailedLoginAttempts,
		LockedUntil:         u.LockedUntil,
	}, err
}

// CompleteLogin rejects an intervening password change, suspension or lock.
func (d directory) CompleteLogin(ctx context.Context, c auth.Credential, now time.Time) (bool, error) {
	u, err := d.s.locked(ctx, c.ID)
	if errors.Is(err, auth.ErrAccountNotFound) {
		return false, nil
	}
	if err != nil || !u.Active ||
		u.PasswordHash != c.PasswordHash || u.Username != c.Username ||
		u.LockedUntil != nil && u.LockedUntil.After(now) {
		return false, err
	}
	err = d.s.db.Query[account.User]().UpdateByID(ctx, c.ID, map[string]any{
		"failed_login_attempts": 0,
		"locked_until":          nil,
		"last_login_at":         now,
		"last_seen_at":          now,
		"updated_at":            now,
	})
	return err == nil, err
}

// RecordFailure counts attempts across addresses under one account lock.
func (d directory) RecordFailure(ctx context.Context, id int64, p auth.LoginPolicy, now time.Time) (bool, error) {
	u, err := d.s.locked(ctx, id)
	if err != nil {
		return false, err
	}
	if u.LockedUntil != nil && u.LockedUntil.After(now) {
		return true, nil
	}
	if !u.Active {
		return false, nil
	}
	n := u.FailedLoginAttempts + 1
	var until *time.Time
	if n >= p.LockoutAttempts {
		n = 0
		t := now.Add(p.LockoutDuration)
		until = &t
	}
	err = d.s.db.Query[account.User]().UpdateByID(ctx, id, map[string]any{
		"failed_login_attempts": n,
		"locked_until":          until,
		"updated_at":            now,
	})
	return until != nil, err
}

// ByLogin uses the same mapping during preflight and commit.
func (s Store) ByLogin(ctx context.Context, name string) (auth.Credential, error) {
	return s.accounts().ByLogin(ctx, name)
}

// attempts scopes the rate limiter to one normalized identifier and address.
func (s Store) attempts(name, ip string) records.AuthLoginAttemptQuery {
	return s.db.Query[records.AuthLoginAttempt]().Filter(
		records.AuthLoginAttempts().Scope.Eq("login"),
		records.AuthLoginAttempts().Identifier.Eq(name),
		records.AuthLoginAttempts().IPAddress.Eq(ip),
	)
}

// BlockedUntil excludes blocked callers before hashing.
func (s Store) BlockedUntil(ctx context.Context, name, ip string) (time.Time, error) {
	r, err := s.attempts(name, ip).First(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil || r.BlockedUntil == nil {
		return time.Time{}, err
	}
	return *r.BlockedUntil, nil
}

// WithinLogin commits the rate tracker, user activity and session together.
func (s Store) WithinLogin(ctx context.Context, work func(auth.LoginTx) error) error {
	return s.within(ctx, func(tx Store) error {
		return work(&loginTx{LoginAccounts: owners.Guard{Accounts: tx.accounts()}, Store: tx.Sessions(), s: tx})
	})
}

// loginTx remembers the tracker acquired by this attempt.
type loginTx struct {
	auth.LoginAccounts
	ormsession.Store
	s  Store
	id int64
}

// LockAttempt serializes concurrent first attempts on the unique tracker key.
func (t *loginTx) LockAttempt(ctx context.Context, name, ip string, now time.Time) (auth.Attempt, error) {
	r := records.AuthLoginAttempt{
		Scope:         "login",
		Identifier:    name,
		IPAddress:     ip,
		FirstFailedAt: now,
		LastFailedAt:  now,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	err := r.Query(t.s.db).InsertOrIgnore(ctx, []records.AuthLoginAttempt{r}, "scope", "identifier", "ip_address")
	if err != nil {
		return auth.Attempt{}, err
	}
	q := t.s.attempts(name, ip)
	if t.s.dialect != orm.SQLite {
		q = q.ForUpdate()
	}
	r, err = q.First(ctx)
	t.id = r.ID
	return auth.Attempt{
		Identifier:     name,
		IPAddress:      ip,
		FailedAttempts: r.FailedAttempts,
		FirstFailedAt:  r.FirstFailedAt,
		LastFailedAt:   r.LastFailedAt,
		BlockedUntil:   r.BlockedUntil,
	}, err
}

// SaveAttempt updates only the locked tracker.
func (t *loginTx) SaveAttempt(ctx context.Context, a auth.Attempt) error {
	return t.s.attempts(a.Identifier, a.IPAddress).UpdateByID(ctx, t.id, map[string]any{
		"failed_attempts": a.FailedAttempts,
		"first_failed_at": a.FirstFailedAt,
		"last_failed_at":  a.LastFailedAt,
		"blocked_until":   a.BlockedUntil,
		"updated_at":      a.LastFailedAt,
	})
}

// ClearAttempt removes the tracker after successful authentication.
func (t *loginTx) ClearAttempt(ctx context.Context, name, ip string) error {
	_, err := t.s.attempts(name, ip).WhereID(t.id).Delete(ctx)
	return err
}

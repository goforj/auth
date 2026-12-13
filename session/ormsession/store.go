// Package ormsession stores browser session digests through native GoForj ORM queries.
package ormsession

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/internal/owners"
	"github.com/goforj/auth/session"
	"goforj.dev/orm"
)

// Store shares the caller's pool or transaction. Account eligibility belongs to the login driver.
type Store struct{ db orm.DB }

// New directs session reads to the primary so replica lag cannot undo a committed revocation.
func New(db orm.DB) Store { return Store{db.Primary()} }

// InsertSession stores only the digest and deadlines on the login transaction.
func (s Store) InsertSession(ctx context.Context, in auth.LoginSession) error {
	if in.AccountID <= 0 || in.SessionID == "" || in.Digest == "" || in.IdleTimeout < 0 ||
		!in.ExpiresAt.After(in.CreatedAt) || in.ExpiresAt.After(in.AbsoluteExpiresAt) {
		return auth.ErrBrowserUnauthorized
	}
	in.CreatedAt = in.CreatedAt.UTC()
	in.ExpiresAt = in.ExpiresAt.UTC()
	in.AbsoluteExpiresAt = in.AbsoluteExpiresAt.UTC()
	r := Record{
		ID:                      in.SessionID,
		UserID:                  in.AccountID,
		RefreshTokenHash:        in.Digest,
		BrowserRefreshTokenHash: in.Digest,
		ExpiresAt:               in.ExpiresAt,
		BrowserRefreshExpiresAt: &in.ExpiresAt,
		AbsoluteExpiresAt:       &in.AbsoluteExpiresAt,
		IdleTimeoutNS:           int64(in.IdleTimeout),
		CreatedAt:               in.CreatedAt,
		UpdatedAt:               in.CreatedAt,
		LastSeenAt:              &in.CreatedAt,
		IPAddress:               in.Client.IPAddress,
		UserAgent:               in.Client.UserAgent,
	}
	return r.Query(s.db).Insert(ctx, &r)
}

// active excludes revoked sessions before returning any client metadata.
func (s Store) active(now time.Time) RecordQuery {
	return Record{}.Query(s.db).Where("revoked_at IS NULL").Where("expires_at > ?", now.UTC())
}

// ActiveSession returns the persisted observation for the account eligibility check.
func (s Store) ActiveSession(ctx context.Context, id string, now time.Time) (auth.ActiveSession, error) {
	r, err := s.active(now).ByID(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return auth.ActiveSession{}, auth.ErrBrowserUnauthorized
	}
	if err != nil {
		return auth.ActiveSession{}, err
	}
	a := auth.ActiveSession{
		Principal:         auth.Principal{AccountID: r.UserID, SessionID: r.ID},
		Digest:            r.RefreshTokenHash,
		ExpiresAt:         r.ExpiresAt,
		AbsoluteExpiresAt: r.AbsoluteExpiresAt,
		IdleTimeout:       time.Duration(r.IdleTimeoutNS),
	}
	if r.ID != id || !r.validAt(now) {
		return auth.ActiveSession{}, auth.ErrBrowserUnauthorized
	}
	return a, nil
}

// RotateDigest replaces the observed digest once and rolls back if the deadline passes during the write.
// For account eligibility checks, call it on the transaction that holds the account lock.
func (s Store) RotateDigest(ctx context.Context, a auth.ActiveSession, next string, deadline time.Time, client session.Client) error {
	if a.AccountID <= 0 || a.SessionID == "" || a.Digest == "" || next == "" || next == a.Digest {
		return auth.ErrBrowserUnauthorized
	}
	return s.db.Transaction(ctx, func(tx orm.DB) error {
		return New(tx).rotate(ctx, a, next, deadline.UTC(), client)
	})
}

// rotate checks expiry again inside the transaction after any contention on the row.
func (s Store) rotate(ctx context.Context, a auth.ActiveSession, next string, deadline time.Time, client session.Client) error {
	now := time.Now().UTC()
	if err := owners.CheckRotation(a, deadline, now); err != nil {
		return err
	}
	q := s.active(now).
		Where("user_id = ?", a.AccountID).
		Where("refresh_token_hash = ?", a.Digest).
		Where("expires_at = ?", a.ExpiresAt).
		Where("idle_timeout_ns = ?", int64(a.IdleTimeout))
	if a.AbsoluteExpiresAt == nil {
		q = q.Where("absolute_expires_at IS NULL")
	} else {
		q = q.Where("absolute_expires_at = ?", *a.AbsoluteExpiresAt)
	}
	err := q.UpdateByID(ctx, a.SessionID, map[string]any{
		"refresh_token_hash":           next,
		"browser_refresh_token_hash":   next,
		"expires_at":                   deadline,
		"browser_refresh_expires_at":   deadline,
		"refresh_rotated_at":           now,
		"last_seen_at":                 now,
		"updated_at":                   now,
		"user_agent":                   client.UserAgent,
		"ip_address":                   client.IPAddress,
		"previous_refresh_token_hash":  "",
		"previous_refresh_valid_until": nil,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return auth.ErrBrowserUnauthorized
	}
	if err != nil {
		return err
	}
	return owners.CheckRotation(a, deadline, time.Now().UTC())
}

// validAt rejects invalid lifetimes even if the effective deadline still lies ahead.
func (r Record) validAt(now time.Time) bool {
	if r.IdleTimeoutNS < 0 || !r.ExpiresAt.After(now) {
		return false
	}
	if r.AbsoluteExpiresAt == nil {
		return r.IdleTimeoutNS == 0
	}
	return !r.ExpiresAt.After(*r.AbsoluteExpiresAt)
}

// ActiveForAccount returns the owner's sessions newest first.
func (s Store) ActiveForAccount(ctx context.Context, id int64, at time.Time) ([]Record, error) {
	if id <= 0 {
		return nil, auth.ErrBrowserUnauthorized
	}
	rows, err := s.active(at).Where("user_id = ?", id).OrderByDesc("created_at").OrderBy("id").All(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(rows, func(r Record) bool { return !r.validAt(at) }), nil
}

// revocation keeps the mutation and its audit timestamp in one statement.
type revocation struct{ at time.Time }

// Assignments limits changes to the two revocation columns.
func (r revocation) Assignments(*Record) ([]string, []any) {
	return []string{"revoked_at", "updated_at"}, []any{r.at, r.at}
}

// Revoke guards ownership even when the session identifier came from a client.
func (s Store) Revoke(ctx context.Context, id int64, sid string) error {
	if id <= 0 || sid == "" {
		return auth.ErrBrowserUnauthorized
	}
	_, err := Record{}.Query(s.db).
		Where("user_id = ?", id).
		Where("revoked_at IS NULL").
		WhereID(sid).
		Update(ctx, revocation{time.Now().UTC()})
	return err
}

// RevokeForAccount retains only the explicitly authorized session, or revokes all when keep is empty.
func (s Store) RevokeForAccount(ctx context.Context, id int64, keep string, at time.Time) error {
	if id <= 0 {
		return auth.ErrBrowserUnauthorized
	}
	q := Record{}.Query(s.db).Where("user_id = ?", id).Where("revoked_at IS NULL")
	if keep != "" {
		q = q.Where("id <> ?", keep)
	}
	_, err := q.Update(ctx, revocation{at.UTC()})
	return err
}

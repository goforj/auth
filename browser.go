package auth

import (
	"context"
	"errors"
	"time"

	"github.com/goforj/auth/session"
)

// BrowserStore adds explicit refresh and logout to login.
type BrowserStore interface {
	LoginStore
	// ActiveSession reads the current owner and rejects revoked, expired or disabled sessions with ErrBrowserUnauthorized.
	ActiveSession(context.Context, string, time.Time) (ActiveSession, error)
	// RotateDigest must atomically replace the observed digest and expiry with the supplied values.
	// Reject stale lifetime settings, ineligible owners, revoked sessions and expired sessions.
	RotateDigest(ctx context.Context, observed ActiveSession, nextDigest string, expiresAt time.Time, client session.Client) error
	// Revoke invalidates the identified account's session.
	Revoke(context.Context, int64, string) error
}

// ActiveSession binds current account identity to the stored session and absolute deadline.
type ActiveSession struct {
	Principal
	Username          string
	Digest            string `json:"-"`
	ExpiresAt         time.Time
	AbsoluteExpiresAt *time.Time
	IdleTimeout       time.Duration
}

// AccessCredentials signs and verifies browser access credentials.
type AccessCredentials interface {
	Sign(session.Access) (string, error)
	Verify(string) (session.Access, error)
}

// Browser uses explicit refresh and one hard deadline per login. Refresh can renew a shorter idle window.
type Browser struct {
	service   *Service
	store     BrowserStore
	signer    AccessCredentials
	accessTTL time.Duration
}

// NewBrowser binds a migrated store and access signer for authweb's standard handlers.
func NewBrowser(store BrowserStore, signer AccessCredentials) *Browser {
	return &Browser{service: New(store), store: store, signer: signer, accessTTL: 15 * time.Minute}
}

// WithPolicy returns a copy with one set of session deadlines and a bounded access lifetime.
func (b Browser) WithPolicy(policy LoginPolicy, accessTTL time.Duration) *Browser {
	b.service = b.service.WithPolicy(policy)
	if accessTTL <= 0 {
		accessTTL = 15 * time.Minute
	}
	b.accessTTL = accessTTL
	return &b
}

// WithIdleTimeout limits new sessions to the time between successful refreshes.
// A nonpositive duration restores fixed expiry. Existing sessions keep their original policy.
func (b Browser) WithIdleTimeout(timeout time.Duration) *Browser {
	service := *b.service
	service.idleTimeout = max(timeout, 0)
	b.service = &service
	return &b
}

// sessionDeadline bounds each renewal by the original login lifetime.
func sessionDeadline(now, absolute time.Time, idle time.Duration) time.Time {
	if idle > 0 && now.Add(idle).Before(absolute) {
		return now.Add(idle)
	}
	return absolute
}

// validAt treats sessions created before the lifetime migration as fixed.
func (a ActiveSession) validAt(now time.Time) bool {
	if !a.ExpiresAt.After(now) || a.IdleTimeout < 0 {
		return false
	}
	if a.AbsoluteExpiresAt == nil {
		return a.IdleTimeout == 0
	}
	return !a.ExpiresAt.After(*a.AbsoluteExpiresAt)
}

// WithPasswords selects the login codec without changing existing browser instances.
func (b Browser) WithPasswords(passwords Passwords) *Browser {
	b.service = b.service.WithPasswords(passwords)
	return &b
}

// sign limits access to the remaining session lifetime, including the last rotation before expiry.
func (b *Browser) sign(user string, id int64, refresh session.RefreshToken, deadline time.Time) (session.TokenPair, error) {
	return (LoginResult{Username: user, AccountID: id, Refresh: refresh, ExpiresAt: deadline}).Sign(b.signer, b.accessTTL)
}

// Sign prepares access credentials bounded by the session deadline. Discard them on rollback.
func (r LoginResult) Sign(signer AccessCredentials, ttl time.Duration) (session.TokenPair, error) {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	user, id, refresh, deadline := r.Username, r.AccountID, r.Refresh, r.ExpiresAt
	expires := time.Now().UTC().Add(ttl)
	if expires.After(deadline) {
		expires = deadline
	}
	access, err := signer.Sign(session.Access{Username: user, AccountID: id, SessionID: refresh.SessionID(), ExpiresAt: expires})
	if err != nil {
		return session.TokenPair{}, err
	}
	return session.TokenPair{AccessToken: access, AccessExpiresAt: expires, RefreshToken: refresh.Encode(), RefreshExpiresAt: deadline}, nil
}

// Login signs inside the transaction and publishes only committed credentials.
func (b *Browser) Login(ctx context.Context, input LoginInput) (string, session.TokenPair, error) {
	var pair session.TokenPair
	result, err := b.service.AuthenticatePrepared(ctx, input, func(_ LoginTx, r LoginResult) error {
		var err error
		pair, err = b.sign(r.Username, r.AccountID, r.Refresh, r.ExpiresAt)
		return err
	})
	if err != nil {
		return "", session.TokenPair{}, err
	}
	return result.Username, pair, nil
}

// BrowserResult carries the verified username and any committed replacement credentials.
type BrowserResult struct {
	principal Principal
	username  string
	pair      *session.TokenPair
}

// Context provides the account and session to downstream handlers.
func (r BrowserResult) Context(ctx context.Context) context.Context {
	return WithPrincipal(ctx, r.principal)
}

// IssuedTokens returns nil on protected reads.
func (r BrowserResult) IssuedTokens() *session.TokenPair { return r.pair }

// PublicProfile exposes only the current username.
func (r BrowserResult) PublicProfile() string { return r.username }

// Authenticate requires valid access and checks the current account on each request.
func (b *Browser) Authenticate(ctx context.Context, access, _ string, _ session.Client) (BrowserResult, error) {
	claims, err := b.signer.Verify(access)
	if err != nil {
		if errors.Is(err, session.ErrInvalidAccess) {
			return BrowserResult{}, ErrBrowserUnauthorized
		}
		return BrowserResult{}, err
	}
	row, err := b.store.ActiveSession(ctx, claims.SessionID, time.Now().UTC())
	if err != nil {
		return BrowserResult{}, err
	}
	if !row.validAt(time.Now().UTC()) || row.AccountID != claims.AccountID || row.SessionID != claims.SessionID {
		return BrowserResult{}, ErrBrowserUnauthorized
	}
	return BrowserResult{principal: row.Principal, username: row.Username}, nil
}

// Refresh rotates exactly once and keeps the original login's absolute deadline.
func (b *Browser) Refresh(ctx context.Context, raw string, client session.Client) (BrowserResult, error) {
	old, err := session.ParseRefreshToken(raw)
	if err != nil {
		return BrowserResult{}, ErrBrowserUnauthorized
	}
	row, err := b.store.ActiveSession(ctx, old.SessionID(), time.Now().UTC())
	if err != nil {
		return BrowserResult{}, err
	}
	now := time.Now().UTC()
	if !row.validAt(now) || row.SessionID != old.SessionID() || !old.Matches(row.Digest) {
		return BrowserResult{}, ErrBrowserUnauthorized
	}
	next, err := session.NewRefreshToken(row.SessionID)
	if err != nil {
		return BrowserResult{}, err
	}
	deadline := row.ExpiresAt
	if row.IdleTimeout > 0 {
		deadline = sessionDeadline(now, *row.AbsoluteExpiresAt, row.IdleTimeout)
	}
	pair, err := b.sign(row.Username, row.AccountID, next, deadline)
	if err != nil {
		return BrowserResult{}, err
	}
	if err = b.store.RotateDigest(ctx, row, next.Digest(), deadline, client); err != nil {
		return BrowserResult{}, err
	}
	return BrowserResult{principal: row.Principal, username: row.Username, pair: &pair}, nil
}

// Revoke supports the account-bound logout handler.
func (b *Browser) Revoke(ctx context.Context, id int64, sid string) error {
	return b.store.Revoke(ctx, id, sid)
}

package ormauth

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/internal/owners"
	"github.com/goforj/auth/ormauth/internal/account"
	"github.com/goforj/auth/ormauth/internal/records"
	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/ormsession"
	"goforj.dev/orm"
)

// BrowserPolicy controls request activity independently of the absolute login lifetime.
type BrowserPolicy struct {
	// Login sets account limits and the fixed lifetime for each login.
	Login auth.LoginPolicy
	// AccessTTL defaults to fifteen minutes and cannot exceed the session deadline.
	AccessTTL time.Duration
	// IdleTimeout measures inactivity from the last persisted activity. Zero disables it.
	IdleTimeout time.Duration
	// WriteInterval coalesces activity writes. Zero persists every request.
	WriteInterval time.Duration
	// RotationGrace allows an in-flight request from the rotating client to finish.
	// Zero disables recovery. Explicit refresh always requires the current credential.
	RotationGrace time.Duration
	// OnChange invalidates application snapshots after a committed activity change.
	OnChange func(context.Context, auth.Principal)
}

// Browser coordinates automatic renewal and explicit rotation on the primary database.
type Browser struct {
	store  *Store
	signer auth.AccessCredentials
	policy BrowserPolicy
}

// Browser binds login, request authentication and rotation to the same database.
func (s *Store) Browser(signer auth.AccessCredentials, policy BrowserPolicy) *Browser {
	if policy.AccessTTL <= 0 {
		policy.AccessTTL = 15 * time.Minute
	}
	return &Browser{store: s, signer: signer, policy: policy}
}

// Login delegates password verification and session creation to the transactional login service.
func (b *Browser) Login(ctx context.Context, input auth.LoginInput) (string, session.TokenPair, error) {
	return auth.NewBrowser(b.store, b.signer).WithPolicy(b.policy.Login, b.policy.AccessTTL).Login(ctx, input)
}

// Revoke invalidates the application snapshot only after the database write succeeds.
func (b *Browser) Revoke(ctx context.Context, id int64, sid string) error {
	if err := b.store.Revoke(ctx, id, sid); err != nil {
		return err
	}
	b.changed(ctx, auth.Principal{AccountID: id, SessionID: sid})
	return nil
}

// changed keeps application cache operations outside the database transaction.
func (b *Browser) changed(ctx context.Context, p auth.Principal) {
	if b.policy.OnChange != nil {
		b.policy.OnChange(ctx, p)
	}
}

// Activity reports the authenticated owner and any cookies to publish after commit.
type Activity struct {
	auth.Principal
	username string
	tokens   *session.TokenPair
	SeenAt   time.Time
}

// Context passes the verified identity to the protected handler.
func (a Activity) Context(ctx context.Context) context.Context {
	return auth.WithPrincipal(ctx, a.Principal)
}

// IssuedTokens is nil when the request can keep its existing cookies.
func (a Activity) IssuedTokens() *session.TokenPair { return a.tokens }

// PublicProfile returns the current username from the account directory.
func (a Activity) PublicProfile() string { return a.username }

// Authenticate prefers valid access and renews expired access without rotating the browser's cookie.
func (b *Browser) Authenticate(ctx context.Context, access, refresh string, client session.Client) (Activity, error) {
	if access != "" {
		claims, err := b.signer.Verify(access)
		if err == nil {
			return b.access(ctx, claims)
		}
		if !errors.Is(err, session.ErrInvalidAccess) {
			return Activity{}, err
		}
	}
	return b.renew(ctx, refresh, client, false)
}

// Refresh rotates the current credential exactly once, including across separate application instances.
func (b *Browser) Refresh(ctx context.Context, refresh string, client session.Client) (Activity, error) {
	return b.renew(ctx, refresh, client, true)
}

// active reads session state from the primary even when a profile has been cached.
func (b *Browser) active(ctx context.Context, s *Store, id string, lock bool) (ormsession.Record, error) {
	q := s.db.Query[ormsession.Record]()
	if lock && s.dialect != orm.SQLite {
		q = q.ForUpdate()
	}
	row, err := q.ByID(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return row, auth.ErrBrowserUnauthorized
	}
	if err != nil {
		return row, err
	}
	return row, b.checkActivity(row, id)
}

// checkActivity applies the same expiry checks to projections and locked rows.
func (b *Browser) checkActivity(row ormsession.Record, id string) error {
	now := time.Now().UTC()
	if row.ID != id || row.RevokedAt != nil || !row.ExpiresAt.After(now) || row.IdleTimeoutNS < 0 ||
		row.AbsoluteExpiresAt == nil && row.IdleTimeoutNS != 0 ||
		row.AbsoluteExpiresAt != nil && row.ExpiresAt.After(*row.AbsoluteExpiresAt) {
		return auth.ErrBrowserUnauthorized
	}
	seen := row.CreatedAt
	if row.LastSeenAt != nil {
		seen = *row.LastSeenAt
	}
	if b.policy.IdleTimeout > 0 && !seen.Add(b.policy.IdleTimeout).After(now) {
		return auth.ErrBrowserUnauthorized
	}
	return nil
}

// accessState joins the stock owner and session on the primary. Custom
// directories keep their own lookup so their eligibility rules still run.
func (b *Browser) accessState(ctx context.Context, id string) (ormsession.Record, string, error) {
	if b.store.bind != nil {
		row, err := b.active(ctx, b.store, id, false)
		return row, "", err
	}
	db := b.store.db
	a, u := records.SessionActivities(), account.Users()
	type ownerName struct{ Username string }
	rows, err := db.Query[records.SessionActivity]().
		Filter(a.ID.Eq(id)).
		InnerJoinAs[records.SessionActivity, ownerName](
		ctx, a.UserID,
		db.Query[account.User]().Filter(u.Active.Eq(true)), u.ID,
	)
	if err != nil {
		return ormsession.Record{}, "", err
	}
	if len(rows) != 1 || rows[0].Left.UserID <= 0 {
		return ormsession.Record{}, "", auth.ErrBrowserUnauthorized
	}
	v := rows[0].Left
	row := ormsession.Record{
		ID:                v.ID,
		UserID:            v.UserID,
		ExpiresAt:         v.ExpiresAt,
		RevokedAt:         v.RevokedAt,
		CreatedAt:         v.CreatedAt,
		LastSeenAt:        v.LastSeenAt,
		AbsoluteExpiresAt: v.AbsoluteExpiresAt,
		IdleTimeoutNS:     v.IdleTimeoutNS,
	}
	return row, rows[0].Right.Username, b.checkActivity(row, id)
}

// access keeps ordinary requests read-only until activity needs to be persisted.
func (b *Browser) access(ctx context.Context, claims session.Access) (Activity, error) {
	row, username, err := b.accessState(ctx, claims.SessionID)
	if err != nil {
		return Activity{}, err
	}
	if row.UserID != claims.AccountID {
		return Activity{}, auth.ErrBrowserUnauthorized
	}
	now := time.Now().UTC()
	interval := b.policy.WriteInterval
	if b.policy.IdleTimeout > 0 {
		interval = min(interval, b.policy.IdleTimeout/4)
	}
	if row.LastSeenAt == nil || now.Sub(*row.LastSeenAt) >= interval {
		return b.change(ctx, row, transition{})
	}
	if b.store.bind != nil {
		owner, err := owners.Lookup(ctx, b.store.accounts(), row.UserID, false)
		if err != nil {
			return Activity{}, err
		}
		username = owner.Username
	}
	return Activity{
		Principal: auth.Principal{AccountID: row.UserID, SessionID: row.ID},
		username:  username,
		SeenAt:    now,
	}, nil
}

// transition carries an optional renewal. Ordinary activity only advances the timestamp.
type transition struct {
	token  session.RefreshToken
	client session.Client
	rotate bool
}

// renew verifies the current row under the same locks that protect rotation.
func (b *Browser) renew(ctx context.Context, raw string, client session.Client, rotate bool) (Activity, error) {
	token, err := session.ParseRefreshToken(raw)
	if err != nil {
		return Activity{}, auth.ErrBrowserUnauthorized
	}
	row, err := b.active(ctx, b.store, token.SessionID(), false)
	if err != nil {
		return Activity{}, err
	}
	return b.change(ctx, row, transition{token: token, client: client, rotate: rotate})
}

// issue signs only after verifying the locked session and its current owner.
func (b *Browser) issue(ctx context.Context, tx *Store, a Activity, r ormsession.Record, t transition) (*session.TokenPair, error) {
	current := t.token.Matches(r.RefreshTokenHash)
	if !current && (t.rotate || !b.previous(r, t.token, t.client, a.SeenAt)) {
		return nil, auth.ErrBrowserUnauthorized
	}
	login := auth.LoginResult{
		AccountID: a.AccountID,
		Username:  a.username,
		Refresh:   t.token,
		ExpiresAt: r.ExpiresAt,
	}
	if t.rotate {
		next, err := session.NewRefreshToken(r.ID)
		if err != nil {
			return nil, err
		}
		login.Refresh = next
		if r.IdleTimeoutNS > 0 {
			deadline := a.SeenAt.Add(time.Duration(r.IdleTimeoutNS))
			if deadline.After(*r.AbsoluteExpiresAt) {
				deadline = *r.AbsoluteExpiresAt
			}
			login.ExpiresAt = deadline
		}
	}
	pair, err := login.Sign(b.signer, b.policy.AccessTTL)
	if err != nil {
		return nil, err
	}
	if t.rotate {
		observed := auth.ActiveSession{
			Principal:         a.Principal,
			Username:          a.username,
			Digest:            r.RefreshTokenHash,
			ExpiresAt:         r.ExpiresAt,
			AbsoluteExpiresAt: r.AbsoluteExpiresAt,
			IdleTimeout:       time.Duration(r.IdleTimeoutNS),
		}
		if err := tx.Sessions().RotateDigest(ctx, observed, login.Refresh.Digest(), login.ExpiresAt, t.client); err != nil {
			return nil, err
		}
		if b.policy.RotationGrace > 0 {
			err = tx.db.Query[ormsession.Record]().UpdateByID(ctx, r.ID, map[string]any{
				"previous_refresh_token_hash":  r.RefreshTokenHash,
				"previous_refresh_valid_until": a.SeenAt.Add(b.policy.RotationGrace),
				"previous_refresh_user_agent":  t.client.UserAgent,
				"previous_refresh_ip_address":  t.client.IPAddress,
			})
			if err != nil {
				return nil, err
			}
		}
	}
	if !current {
		pair.RefreshToken = ""
	}
	return &pair, nil
}

// previous binds recovery to the immediately preceding digest and a fixed rotation deadline.
func (b *Browser) previous(r ormsession.Record, token session.RefreshToken, client session.Client, now time.Time) bool {
	return b.policy.RotationGrace > 0 && r.RefreshRotatedAt != nil && r.PreviousRefreshValidUntil != nil &&
		now.Before(*r.PreviousRefreshValidUntil) && now.Before(r.RefreshRotatedAt.Add(b.policy.RotationGrace)) &&
		r.PreviousRefreshUserAgent == client.UserAgent && r.PreviousRefreshIPAddress == client.IPAddress &&
		token.Matches(r.PreviousRefreshTokenHash)
}

// change locks the account before the session so all writes follow the login driver's lock order.
func (b *Browser) change(ctx context.Context, observed ormsession.Record, t transition) (Activity, error) {
	var result Activity
	err := b.store.within(ctx, func(tx Store) error {
		owner, err := owners.Lookup(ctx, tx.accounts(), observed.UserID, true)
		if err != nil {
			return err
		}
		row, err := b.active(ctx, &tx, observed.ID, true)
		if err != nil {
			return err
		}
		if row.UserID != owner.ID {
			return auth.ErrBrowserUnauthorized
		}
		result = Activity{
			Principal: auth.Principal{AccountID: row.UserID, SessionID: row.ID},
			username:  owner.Username,
			SeenAt:    time.Now().UTC(),
		}
		if t.token.SessionID() != "" {
			result.tokens, err = b.issue(ctx, &tx, result, row, t)
			if err != nil {
				return err
			}
		}
		if !t.rotate {
			if err := tx.db.Query[ormsession.Record]().UpdateByID(ctx, row.ID, map[string]any{
				"last_seen_at": result.SeenAt,
				"updated_at":   result.SeenAt,
			}); err != nil {
				return err
			}
		}
		if !row.ExpiresAt.After(time.Now().UTC()) {
			return auth.ErrBrowserUnauthorized
		}
		return nil
	})
	if err != nil {
		return Activity{}, err
	}
	b.changed(ctx, result.Principal)
	return result, nil
}

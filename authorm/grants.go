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

// GrantStore keeps reset and verification tokens in separate tables.
type GrantStore struct {
	s       Store
	changed func(context.Context, GrantChange)
}

// GrantChange identifies the account and session snapshots affected by a recovery write.
type GrantChange struct {
	AccountID         int64
	RevokedSessionIDs []string
}

// OnChange reports committed account changes once per account. With an outer
// transaction, collect the changes and apply them only after that transaction commits.
func (g GrantStore) OnChange(fn func(context.Context, GrantChange)) GrantStore {
	g.changed = fn
	return g
}

// Grants shares the login directory and transaction policy with recovery.
func (s Store) Grants() GrantStore { return GrantStore{s: s} }

// grantAccount projects only the fields needed by recovery.
func grantAccount(u account.User) auth.GrantAccount {
	return auth.GrantAccount{
		ID:              u.ID,
		Active:          u.Active,
		Email:           u.Email,
		PasswordHash:    u.PasswordHash,
		EmailVerifiedAt: u.EmailVerifiedAt,
	}
}

// ByLogin resolves the same principal as password login.
func (g GrantStore) ByLogin(ctx context.Context, name string) (auth.GrantAccount, error) {
	u, err := g.s.lookup(ctx, name, false)
	return grantAccount(u), err
}

// FindGrant rejects expired and already consumed tokens before costly password work.
func (g GrantStore) FindGrant(ctx context.Context, k auth.GrantKind, digest string, now time.Time) (auth.Grant, error) {
	var a auth.Grant
	var err error
	if k == auth.PasswordReset {
		var r records.AuthPasswordReset
		r, err = g.s.db.Query[records.AuthPasswordReset]().
			Filter(
				records.AuthPasswordResets().TokenHash.Eq(digest),
				records.AuthPasswordResets().UsedAt.IsNull(),
			).
			First(ctx)
		a = auth.Grant{
			ID:                    r.ID,
			UserID:                r.UserID,
			TokenHash:             r.TokenHash,
			IssuedEmail:           r.IssuedEmail,
			CredentialFingerprint: r.CredentialFingerprint,
			ExpiresAt:             r.ExpiresAt,
			CreatedAt:             r.CreatedAt,
		}
	} else {
		var r records.AuthEmailVerification
		r, err = g.s.db.Query[records.AuthEmailVerification]().
			Filter(
				records.AuthEmailVerifications().TokenHash.Eq(digest),
				records.AuthEmailVerifications().UsedAt.IsNull(),
			).
			First(ctx)
		a = auth.Grant{
			ID:          r.ID,
			UserID:      r.UserID,
			TokenHash:   r.TokenHash,
			IssuedEmail: r.IssuedEmail,
			ExpiresAt:   r.ExpiresAt,
			CreatedAt:   r.CreatedAt,
		}
	}
	if errors.Is(err, sql.ErrNoRows) || err == nil && (a.TokenHash != digest || !a.ExpiresAt.After(now)) {
		return auth.Grant{}, auth.ErrInvalidGrant
	}
	return a, err
}

// WithinGrants commits account changes, token consumption and revocation together.
func (g GrantStore) WithinGrants(ctx context.Context, work func(auth.GrantTx) error) error {
	var changes map[int64][]string
	err := g.s.within(ctx, func(tx Store) error {
		if g.changed != nil {
			changes = make(map[int64][]string)
		}
		return work(grantTx{GrantStore: tx.Grants(), ctx: ctx, changes: changes})
	})
	if err != nil {
		return err
	}
	for id, sessions := range changes {
		g.changed(ctx, GrantChange{AccountID: id, RevokedSessionIDs: sessions})
	}
	return nil
}

// grantTx uses the same transaction for both grant kinds.
type grantTx struct {
	GrantStore
	ctx     context.Context
	changes map[int64][]string
}

// track collects successful writes until the transaction finishes.
func (t grantTx) track(id int64, sessions []string, err error) error {
	if err == nil && t.changes != nil {
		t.changes[id] = append(t.changes[id], sessions...)
	}
	return err
}

// Lock applies Project eligibility after reserving the account.
func (t grantTx) Lock(ctx context.Context, id int64) (auth.GrantAccount, error) {
	u, err := t.s.locked(ctx, id)
	if err == nil && t.s.bind != nil {
		u.Active, err = owners.Eligible(ctx, t.s.accounts(), id, u.Active)
	}
	return grantAccount(u), err
}

// SetPassword clears the lockout on credential replacement.
func (t grantTx) SetPassword(ctx context.Context, id int64, hash string, now time.Time) error {
	err := t.s.db.Query[account.User]().UpdateByID(ctx, id, map[string]any{
		"password_hash":         hash,
		"failed_login_attempts": 0,
		"locked_until":          nil,
		"last_seen_at":          now,
		"updated_at":            now,
	})
	return t.track(id, nil, err)
}

// SetEmail requires fresh proof for the replacement address.
func (t grantTx) SetEmail(ctx context.Context, id int64, email string, now time.Time) error {
	err := t.s.db.Query[account.User]().UpdateByID(ctx, id, map[string]any{"email": email, "email_verified_at": nil, "updated_at": now})
	return t.track(id, nil, err)
}

// VerifyEmail checks the exact address observed during the locked transition.
func (t grantTx) VerifyEmail(ctx context.Context, id int64, email string, now time.Time) error {
	err := t.s.db.Query[account.User]().
		Filter(account.Users().Email.Eq(email)).
		UpdateByID(ctx, id, map[string]any{
			"email_verified_at": now,
			"updated_at":        now,
			"last_seen_at":      now,
		})
	return t.track(id, nil, err)
}

// recent checks the resend window without loading token material.
func recent[T any](ctx context.Context, q orm.Query[T], id int64, since, now time.Time) (bool, error) {
	n, err := q.
		Where("user_id = ?", id).
		Where("used_at IS NULL").
		Where("created_at > ?", since).
		Where("expires_at > ?", now).Count(ctx)
	return n > 0, err
}

// RecentGrant checks only the requested purpose.
func (t grantTx) RecentGrant(k auth.GrantKind, id int64, since, now time.Time) (bool, error) {
	if k == auth.PasswordReset {
		return recent(t.ctx, t.s.db.Query[records.AuthPasswordReset]().Query, id, since, now)
	}
	return recent(t.ctx, t.s.db.Query[records.AuthEmailVerification]().Query, id, since, now)
}

// consumption keeps the audit timestamp aligned with consumption.
type consumption[T any] struct{ now time.Time }

// Assignments never overwrites the token binding.
func (c consumption[T]) Assignments(*T) ([]string, []any) {
	return []string{"used_at", "updated_at"}, []any{c.now, c.now}
}

// invalidate leaves previously consumed grants untouched.
func invalidate[T any](ctx context.Context, q orm.Query[T], id int64, now time.Time) error {
	_, err := q.Where("user_id = ?", id).Where("used_at IS NULL").Update(ctx, consumption[T]{now})
	return err
}

// InvalidateGrants closes outstanding links after a credential or address change.
func (t grantTx) InvalidateGrants(k auth.GrantKind, id int64, now time.Time) error {
	if k == auth.PasswordReset {
		return invalidate(t.ctx, t.s.db.Query[records.AuthPasswordReset]().Query, id, now)
	}
	return invalidate(t.ctx, t.s.db.Query[records.AuthEmailVerification]().Query, id, now)
}

// InsertGrant persists only the digest and its original bindings.
func (t grantTx) InsertGrant(k auth.GrantKind, g auth.Grant) error {
	if k == auth.PasswordReset {
		r := records.AuthPasswordReset{
			UserID:                g.UserID,
			TokenHash:             g.TokenHash,
			IssuedEmail:           g.IssuedEmail,
			CredentialFingerprint: g.CredentialFingerprint,
			CreatedAt:             g.CreatedAt,
			UpdatedAt:             g.CreatedAt,
			ExpiresAt:             g.ExpiresAt,
			UserAgent:             g.UserAgent,
			IPAddress:             g.IPAddress,
		}
		return r.Query(t.s.db).Insert(t.ctx, &r)
	}
	r := records.AuthEmailVerification{
		UserID:      g.UserID,
		TokenHash:   g.TokenHash,
		IssuedEmail: g.IssuedEmail,
		CreatedAt:   g.CreatedAt,
		UpdatedAt:   g.CreatedAt,
		ExpiresAt:   g.ExpiresAt,
		UserAgent:   g.UserAgent,
		IPAddress:   g.IPAddress,
	}
	return r.Query(t.s.db).Insert(t.ctx, &r)
}

// claim checks all observed bindings again at the point of consumption.
func claim[T any](ctx context.Context, q orm.Query[T], g auth.Grant, now time.Time) error {
	n, err := q.
		Where("id = ?", g.ID).
		Where("user_id = ?", g.UserID).
		Where("token_hash = ?", g.TokenHash).
		Where("issued_email = ?", g.IssuedEmail).
		Where("used_at IS NULL").
		Where("expires_at > ?", now).
		Update(ctx, consumption[T]{now})
	if err == nil && n != 1 {
		return auth.ErrInvalidGrant
	}
	return err
}

// ClaimGrant additionally binds password reset to the original credential.
func (t grantTx) ClaimGrant(k auth.GrantKind, g auth.Grant, now time.Time) error {
	if k == auth.PasswordReset {
		return claim(t.ctx, t.s.db.Query[records.AuthPasswordReset]().
			Filter(records.AuthPasswordResets().CredentialFingerprint.Eq(g.CredentialFingerprint)).Query, g, now)
	}
	return claim(t.ctx, t.s.db.Query[records.AuthEmailVerification]().Query, g, now)
}

// OwnsSession prevents retaining another account's session on a password change.
func (t grantTx) OwnsSession(id int64, sid string, now time.Time) (bool, error) {
	return t.s.owns(t.ctx, id, sid, now)
}

// RevokeSessions invalidates sessions in the credential transaction.
func (t grantTx) RevokeSessions(id int64, keep string, now time.Time) error {
	var sessions []string
	if t.changes != nil {
		q := t.s.db.Query[ormsession.Record]().
			Where("user_id = ?", id).
			Where("revoked_at IS NULL")
		if keep != "" {
			q = q.Where("id <> ?", keep)
		}
		var err error
		sessions, err = orm.Pluck[string](t.ctx, q, "id")
		if err != nil {
			return err
		}
	}
	return t.track(id, sessions, t.s.Sessions().RevokeForAccount(t.ctx, id, keep, now))
}

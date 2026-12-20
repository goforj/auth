package ormauth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/internal/owners"
	"github.com/goforj/auth/internal/provideraccount"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/oauthflow"
	"github.com/goforj/auth/ormauth/internal/account"
	"github.com/goforj/auth/ormauth/internal/records"
	"github.com/goforj/auth/session/ormsession"
	"goforj.dev/orm"
)

// WithinOAuth separates durable state consumption from the later identity transaction.
func (s Store) WithinOAuth(ctx context.Context, work func(oauthflow.Tx) error) error {
	return s.within(ctx, func(tx Store) error { return work(providerTx{tx.Sessions(), tx, ctx}) })
}

// providerTx binds provider and session operations to the same transaction.
type providerTx struct {
	ormsession.Store
	s   Store
	ctx context.Context
}

// providerAccount excludes credential material from the provider flow.
func providerAccount(u account.User) oauthflow.Account {
	return oauthflow.Account{
		ID:               u.ID,
		Username:         u.Username,
		Email:            u.Email,
		Active:           u.Active,
		HasLocalPassword: auth.Bcrypt{}.HasLocalPassword(u.PasswordHash),
	}
}

// Lock serializes credential changes with identity linking.
func (t providerTx) Lock(ctx context.Context, id int64) (oauthflow.Account, error) {
	u, err := t.s.locked(ctx, id)
	if err != nil {
		return oauthflow.Account{}, err
	}
	if t.s.bind != nil {
		u.Active, err = owners.Eligible(ctx, t.s.accounts(), id, u.Active)
	}
	return providerAccount(u), err
}

// ByEmail checks collisions without treating an address as proof of ownership.
func (t providerTx) ByEmail(ctx context.Context, email string) (oauthflow.Account, error) {
	u, err := t.s.lookup(ctx, strings.ToLower(strings.TrimSpace(email)), true)
	return providerAccount(u), err
}

// Create prepares the stock provider fields before invoking the shared Project insert.
func (t providerTx) Create(ctx context.Context, i oauth.Identity, now time.Time) (oauthflow.Account, error) {
	name, email, err := provideraccount.Names(i, func(value string, username bool) (bool, error) {
		_, err := t.s.lookup(ctx, value, !username)
		if errors.Is(err, auth.ErrAccountNotFound) {
			return false, nil
		}
		return err == nil, err
	})
	if err != nil {
		return oauthflow.Account{}, err
	}
	a := NewAccount{
		NewAccount: auth.NewAccount{
			Username:    name,
			Email:       email,
			DisplayName: provideraccount.DisplayName(i, name),
			Active:      true,
		},
		AvatarURL: strings.TrimSpace(i.AvatarURL),
	}
	if i.EmailVerified && i.Email != "" {
		a.EmailVerifiedAt = &now
	}
	id, err := t.s.insert(ctx, t.s.db, a)
	if err != nil {
		return oauthflow.Account{}, err
	}
	if id <= 0 {
		return oauthflow.Account{}, auth.ErrInvalidAccountID
	}
	return t.Lock(ctx, id)
}

// RecordLogin touches activity only for the locked active owner.
func (t providerTx) RecordLogin(ctx context.Context, id int64, now time.Time) error {
	return t.s.db.Query[account.User]().
		Filter(account.Users().Active.Eq(true)).
		UpdateByID(ctx, id, map[string]any{
			"last_login_at": now,
			"last_seen_at":  now,
			"updated_at":    now,
		})
}

// VerifyEmail keeps the first verification timestamp for the current address.
func (t providerTx) VerifyEmail(ctx context.Context, id int64, email string, now time.Time) error {
	u, err := t.s.locked(ctx, id)
	if err != nil || u.EmailVerifiedAt != nil || !strings.EqualFold(u.Email, email) {
		return err
	}
	return u.Query(t.s.db).UpdateByID(ctx, id, map[string]any{"email_verified_at": now, "updated_at": now})
}

// InsertState persists only the digest of the browser binding.
func (t providerTx) InsertState(in oauthflow.StateRecord) error {
	r := records.AuthOAuthState(in)
	return r.Query(t.s.db).Insert(t.ctx, &r)
}

// ClaimState compares all bindings exactly, independent of database collation.
func (t providerTx) ClaimState(c oauthflow.Claim, now time.Time) (oauthflow.StateRecord, error) {
	q := t.s.db.Query[records.AuthOAuthState]().Filter(
		records.AuthOAuthStates().State.Eq(c.State),
		records.AuthOAuthStates().UsedAt.IsNull(),
	)
	if t.s.dialect != orm.SQLite {
		q = q.ForUpdate()
	}
	r, err := q.First(t.ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return oauthflow.StateRecord{}, oauthflow.ErrState
	}
	if err != nil {
		return oauthflow.StateRecord{}, err
	}
	if r.State != c.State || r.Provider != c.Provider || r.BrowserBindingHash != c.BrowserBindingHash ||
		r.AppID != c.AppID || r.CallbackURI != c.CallbackURI || !r.ExpiresAt.After(now) ||
		r.LinkUserID != nil && (*r.LinkUserID <= 0 || *r.LinkUserID != c.Principal.AccountID ||
			r.LinkSessionID == "" || r.LinkSessionID != c.Principal.SessionID) {
		return oauthflow.StateRecord{}, oauthflow.ErrState
	}
	if err := r.Query(t.s.db).
		Filter(records.AuthOAuthStates().UsedAt.IsNull()).
		UpdateByID(t.ctx, r.ID, map[string]any{"used_at": now, "updated_at": now}); err != nil {
		return oauthflow.StateRecord{}, err
	}
	r.UsedAt = &now
	r.UpdatedAt = now
	return oauthflow.StateRecord(r), nil
}

// OwnsSession checks effective and absolute deadlines before linking.
func (t providerTx) OwnsSession(p auth.Principal) (bool, error) {
	return t.s.owns(t.ctx, p.AccountID, p.SessionID, time.Now().UTC())
}

// owns distinguishes expired sessions from storage errors.
func (s Store) owns(ctx context.Context, id int64, sid string, now time.Time) (bool, error) {
	a, err := s.Sessions().ActiveSession(ctx, sid, now)
	if errors.Is(err, auth.ErrBrowserUnauthorized) {
		return false, nil
	}
	return err == nil && a.AccountID == id && a.SessionID == sid, err
}

// Identity checks the external key exactly after any database collation rules.
func (t providerTx) Identity(provider, subject string, lock bool) (oauthflow.Identity, error) {
	q := t.s.db.Query[records.AuthIdentity]().Filter(
		records.AuthIdentities().Provider.Eq(provider),
		records.AuthIdentities().ProviderSubject.Eq(subject),
	)
	if lock && t.s.dialect != orm.SQLite {
		q = q.ForUpdate()
	}
	r, err := q.First(t.ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return oauthflow.Identity{}, oauthflow.ErrIdentityNotFound
	}
	if err == nil && (r.Provider != provider || r.ProviderSubject != subject) {
		return oauthflow.Identity{}, oauthflow.ErrAlreadyLinked
	}
	return oauthflow.Identity(r), err
}

// InsertIdentity lets the unique index settle concurrent linkage attempts.
func (t providerTx) InsertIdentity(i *oauthflow.Identity) error {
	r := records.AuthIdentity(*i)
	err := r.Query(t.s.db).Insert(t.ctx, &r)
	i.ID = r.ID
	return err
}

// UpdateIdentity never changes the provider key or its owner.
func (t providerTx) UpdateIdentity(i oauthflow.Identity) error {
	return t.s.db.Query[records.AuthIdentity]().
		Filter(
			records.AuthIdentities().UserID.Eq(i.UserID),
			records.AuthIdentities().Provider.Eq(i.Provider),
			records.AuthIdentities().ProviderSubject.Eq(i.ProviderSubject),
		).
		UpdateByID(t.ctx, i.ID, map[string]any{
			"provider_email":          i.ProviderEmail,
			"provider_email_verified": i.ProviderEmailVerified,
			"provider_username":       i.ProviderUsername,
			"provider_display_name":   i.ProviderDisplayName,
			"provider_avatar_url":     i.ProviderAvatarURL,
			"last_login_at":           i.LastLoginAt,
			"updated_at":              i.UpdatedAt,
		})
}

// IdentityCount runs while the owner is locked.
func (t providerTx) IdentityCount(id int64) (int64, error) {
	return t.s.db.Query[records.AuthIdentity]().
		Filter(records.AuthIdentities().UserID.Eq(id)).
		Count(t.ctx)
}

// DeleteIdentity checks ownership again on removal.
func (t providerTx) DeleteIdentity(id, owner int64) error {
	n, err := t.s.db.Query[records.AuthIdentity]().
		WhereID(id).
		Filter(records.AuthIdentities().UserID.Eq(owner)).
		Delete(t.ctx)
	if err == nil && n != 1 {
		return oauthflow.ErrIdentityNotFound
	}
	return err
}

// Identities returns only the owner's links in stable order.
func (t providerTx) Identities(id int64) ([]oauthflow.Identity, error) {
	rows, err := t.s.db.Query[records.AuthIdentity]().
		Filter(records.AuthIdentities().UserID.Eq(id)).
		Sort(records.AuthIdentities().Provider.Asc(), records.AuthIdentities().CreatedAt.Asc()).
		All(t.ctx)
	if err != nil {
		return nil, err
	}
	out := make([]oauthflow.Identity, len(rows))
	for n, r := range rows {
		out[n] = oauthflow.Identity(r)
	}
	return out, nil
}

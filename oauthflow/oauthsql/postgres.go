// Package oauthsql adds optional OAuth workflows to PostgreSQL account stores.
package oauthsql

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authsql"
	"github.com/goforj/auth/internal/provideraccount"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/oauthflow"
)

// Store binds provider callbacks to PostgreSQL without an ORM.
type Store struct {
	store *authsql.Store
	bind  func(authsql.Executor) oauthflow.Accounts
}

// New uses the login store's transaction, account eligibility and session schema.
func New(store *authsql.Store) Store { return Store{store, DefaultAccounts} }

// WithAccounts replaces the stock provider admission and account mapping.
func (s Store) WithAccounts(bind func(authsql.Executor) oauthflow.Accounts) Store {
	s.bind = bind
	return s
}

// WithinOAuth commits either a state claim or the local identity and session changes.
func (s Store) WithinOAuth(ctx context.Context, work func(oauthflow.Tx) error) error {
	return s.store.WithinTx(ctx, func(tx *authsql.Tx) error {
		return work(oauthTx{s.bind(tx), ctx, tx})
	})
}

// DefaultAccounts supplies the stock provider operations for Project decorators.
func DefaultAccounts(q authsql.Executor) oauthflow.Accounts { return oauthAccounts{q} }

// oauthAccounts keeps credentials private to the account adapter.
type oauthAccounts struct{ q authsql.Executor }

// read projects only current eligibility and local credential availability.
func (a oauthAccounts) read(ctx context.Context, condition string, arg any) (oauthflow.Account, error) {
	var row oauthflow.Account
	var hash string
	err := a.q.QueryRowContext(ctx, "SELECT id,username,email,active,password_hash FROM users WHERE "+condition, arg).Scan(&row.ID, &row.Username, &row.Email, &row.Active, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		err = auth.ErrAccountNotFound
	}
	row.HasLocalPassword = auth.Bcrypt{}.HasLocalPassword(hash)
	return row, err
}

// Lock serializes identity changes with credential changes and login.
func (a oauthAccounts) Lock(ctx context.Context, id int64) (oauthflow.Account, error) {
	return a.read(ctx, "id=$1 FOR UPDATE", id)
}

// ByEmail reports a collision without granting ownership.
func (a oauthAccounts) ByEmail(ctx context.Context, email string) (oauthflow.Account, error) {
	return a.read(ctx, "lower(email)=$1", strings.ToLower(strings.TrimSpace(email)))
}

// Create inserts a provider-only account without assigning a usable password.
func (a oauthAccounts) Create(ctx context.Context, i oauth.Identity, now time.Time) (oauthflow.Account, error) {
	username, email, err := provideraccount.Names(i, func(value string, username bool) (bool, error) {
		var exists bool
		err := a.q.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE lower(email)=$1 OR ($2 AND lower(username)=$1))", value, username).Scan(&exists)
		return exists, err
	})
	if err != nil {
		return oauthflow.Account{}, err
	}
	var verified *time.Time
	if i.EmailVerified && i.Email != "" {
		verified = &now
	}
	row := oauthflow.Account{Username: username, Email: email, Active: true}
	err = a.q.QueryRowContext(ctx, `INSERT INTO users(username,email,display_name,avatar_url,password_hash,active,email_verified_at,created_at,updated_at)
 VALUES($1,$2,$3,$4,'',true,$5,$6,$6) RETURNING id`, username, email, provideraccount.DisplayName(i, username), strings.TrimSpace(i.AvatarURL), verified, now).Scan(&row.ID)
	return row, err
}

// RecordLogin touches only auth activity on the locked account.
func (a oauthAccounts) RecordLogin(ctx context.Context, id int64, now time.Time) error {
	var updated int64
	err := a.q.QueryRowContext(ctx, "UPDATE users SET last_login_at=$2,last_seen_at=$2,updated_at=$2 WHERE id=$1 AND active RETURNING id", id, now).Scan(&updated)
	if errors.Is(err, sql.ErrNoRows) {
		return oauthflow.ErrUnauthorized
	}
	return err
}

// VerifyEmail preserves the original verification timestamp on subsequent logins.
func (a oauthAccounts) VerifyEmail(ctx context.Context, id int64, email string, now time.Time) error {
	_, err := a.q.ExecContext(ctx, "UPDATE users SET email_verified_at=$3,updated_at=$3 WHERE id=$1 AND lower(email)=$2 AND email_verified_at IS NULL", id, email, now)
	return err
}

// oauthTx binds provider state, identity metadata and session writes to one transaction.
type oauthTx struct {
	oauthflow.Accounts
	ctx context.Context
	*authsql.Tx
}

// InsertState stores a digest in place of the initiating browser secret.
func (t oauthTx) InsertState(s oauthflow.StateRecord) error {
	_, err := t.Tx.ExecContext(t.ctx, `INSERT INTO auth_oauth_states
 (provider,state,code_verifier,nonce,link_user_id,link_session_id,browser_binding_hash,app_id,callback_uri,redirect_to,expires_at,created_at,updated_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12)`, s.Provider, s.State, s.CodeVerifier, s.Nonce, s.LinkUserID, s.LinkSessionID, s.BrowserBindingHash, s.AppID, s.CallbackURI, s.RedirectTo, s.ExpiresAt, s.CreatedAt)
	return err
}

// ClaimState consumes exactly one bound state before any external code exchange.
func (t oauthTx) ClaimState(c oauthflow.Claim, now time.Time) (oauthflow.StateRecord, error) {
	var s oauthflow.StateRecord
	err := t.Tx.QueryRowContext(t.ctx, `UPDATE auth_oauth_states SET used_at=$1,updated_at=$1
 WHERE provider=$2 AND state=$3 AND browser_binding_hash=$4 AND app_id=$5 AND callback_uri=$6
 AND used_at IS NULL AND expires_at>$1
 AND (link_user_id IS NULL OR (link_user_id=$7 AND link_session_id=$8 AND link_user_id>0 AND link_session_id<>''))
 RETURNING id,provider,state,code_verifier,nonce,link_user_id,link_session_id,browser_binding_hash,app_id,callback_uri,redirect_to,expires_at,created_at,updated_at,used_at`,
		now, c.Provider, c.State, c.BrowserBindingHash, c.AppID, c.CallbackURI, c.Principal.AccountID, c.Principal.SessionID).Scan(
		&s.ID, &s.Provider, &s.State, &s.CodeVerifier, &s.Nonce, &s.LinkUserID, &s.LinkSessionID, &s.BrowserBindingHash, &s.AppID, &s.CallbackURI, &s.RedirectTo, &s.ExpiresAt, &s.CreatedAt, &s.UpdatedAt, &s.UsedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = oauthflow.ErrState
	}
	return s, err
}

// OwnsSession checks the effective expiry and original hard deadline under the account lock.
func (t oauthTx) OwnsSession(p auth.Principal) (bool, error) {
	var ok bool
	err := t.Tx.QueryRowContext(t.ctx, `SELECT EXISTS(SELECT 1 FROM auth_sessions
 WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>$3 AND idle_timeout_ns>=0
 AND ((absolute_expires_at IS NULL AND idle_timeout_ns=0) OR expires_at<=absolute_expires_at))`, p.SessionID, p.AccountID, time.Now().UTC()).Scan(&ok)
	return ok, err
}

// Lock checks the same Project eligibility as local login and recovery.
func (t oauthTx) Lock(ctx context.Context, id int64) (oauthflow.Account, error) {
	a, err := t.Accounts.Lock(ctx, id)
	if err != nil {
		return oauthflow.Account{}, err
	}
	a.Active, err = t.Eligible(ctx, id, a.Active)
	return a, err
}

// identityFields keeps single and multi-row snapshots in the same order.
const identityFields = "id,user_id,provider,provider_subject,provider_email,provider_email_verified,provider_username,provider_display_name,provider_avatar_url,last_login_at,created_at,updated_at"

// scanIdentity excludes provider credentials and raw profiles from the linkage record.
func scanIdentity(row interface{ Scan(...any) error }) (oauthflow.Identity, error) {
	var i oauthflow.Identity
	err := row.Scan(&i.ID, &i.UserID, &i.Provider, &i.ProviderSubject, &i.ProviderEmail, &i.ProviderEmailVerified, &i.ProviderUsername, &i.ProviderDisplayName, &i.ProviderAvatarURL, &i.LastLoginAt, &i.CreatedAt, &i.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = oauthflow.ErrIdentityNotFound
	}
	return i, err
}

// Identity supports an initial observation followed by a locking read.
func (t oauthTx) Identity(provider, subject string, lock bool) (oauthflow.Identity, error) {
	q := "SELECT " + identityFields + " FROM auth_identities WHERE provider=$1 AND provider_subject=$2"
	if lock {
		q += " FOR UPDATE"
	}
	return scanIdentity(t.Tx.QueryRowContext(t.ctx, q, provider, subject))
}

// InsertIdentity relies on the unique provider and subject constraint to settle races.
func (t oauthTx) InsertIdentity(i *oauthflow.Identity) error {
	err := t.Tx.QueryRowContext(t.ctx, `INSERT INTO auth_identities(user_id,provider,provider_subject,provider_email,provider_email_verified,provider_username,provider_display_name,provider_avatar_url,last_login_at,created_at,updated_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT(provider,provider_subject) DO NOTHING RETURNING id`, i.UserID, i.Provider, i.ProviderSubject, i.ProviderEmail, i.ProviderEmailVerified, i.ProviderUsername, i.ProviderDisplayName, i.ProviderAvatarURL, i.LastLoginAt, i.CreatedAt, i.UpdatedAt).Scan(&i.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return oauthflow.ErrAlreadyLinked
	}
	return err
}

// UpdateIdentity never changes the external key or its owner.
func (t oauthTx) UpdateIdentity(i oauthflow.Identity) error {
	var id int64
	err := t.Tx.QueryRowContext(t.ctx, `UPDATE auth_identities SET provider_email=$5,provider_email_verified=$6,provider_username=$7,provider_display_name=$8,provider_avatar_url=$9,last_login_at=$10,updated_at=$11
 WHERE id=$1 AND user_id=$2 AND provider=$3 AND provider_subject=$4 RETURNING id`, i.ID, i.UserID, i.Provider, i.ProviderSubject, i.ProviderEmail, i.ProviderEmailVerified, i.ProviderUsername, i.ProviderDisplayName, i.ProviderAvatarURL, i.LastLoginAt, i.UpdatedAt).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return oauthflow.ErrAlreadyLinked
	}
	return err
}

// IdentityCount runs while the owning account is locked.
func (t oauthTx) IdentityCount(id int64) (int64, error) {
	var n int64
	err := t.Tx.QueryRowContext(t.ctx, "SELECT count(*) FROM auth_identities WHERE user_id=$1", id).Scan(&n)
	return n, err
}

// DeleteIdentity rechecks ownership at the point of removal.
func (t oauthTx) DeleteIdentity(id, owner int64) error {
	err := t.Tx.QueryRowContext(t.ctx, "DELETE FROM auth_identities WHERE id=$1 AND user_id=$2 RETURNING id", id, owner).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return oauthflow.ErrIdentityNotFound
	}
	return err
}

// Identities lists only links belonging to the requested account.
func (t oauthTx) Identities(id int64) ([]oauthflow.Identity, error) {
	rows, err := t.Tx.QueryContext(t.ctx, "SELECT "+identityFields+" FROM auth_identities WHERE user_id=$1 ORDER BY provider,created_at", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	links := []oauthflow.Identity{}
	for rows.Next() {
		i, err := scanIdentity(rows)
		if err != nil {
			return nil, err
		}
		links = append(links, i)
	}
	return links, rows.Err()
}

package authgorm

import (
	"context"
	"errors"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/internal/owners"
	"github.com/goforj/auth/oauthflow"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// OAuthStore binds provider callbacks to the Project's GORM schema.
type OAuthStore struct {
	directory         func(*gorm.DB) auth.Accounts
	open              func() (*gorm.DB, error)
	bind              func(*gorm.DB) OAuthAccounts
	browser, lifetime bool
	idle              time.Duration
}

// OAuth reuses the login store's eligibility rule and session schema.
func (s *Store) OAuth() OAuthStore {
	return OAuthStore{open: func() (*gorm.DB, error) { return s.db, nil }, bind: DefaultOAuthAccounts, browser: true, lifetime: true, directory: s.directory}
}

// WithAccounts replaces the stock account and admission operations.
func (s OAuthStore) WithAccounts(bind func(*gorm.DB) OAuthAccounts) OAuthStore {
	s.bind = bind
	return s
}

// WithinOAuth commits one state claim or one group of local account changes.
func (s OAuthStore) WithinOAuth(ctx context.Context, work func(oauthflow.Tx) error) error {
	db, err := s.open()
	if err != nil {
		return err
	}
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return work(&oauthTx{OAuthAccounts: s.bind(tx), db: tx, store: s})
	})
}

// oauthTx keeps Project callbacks and session writes on the same connection.
type oauthTx struct {
	OAuthAccounts
	db    *gorm.DB
	store OAuthStore
}

// Lock normalizes missing accounts from existing GORM bindings.
func (t *oauthTx) Lock(ctx context.Context, id int64) (OAuthAccount, error) {
	a, err := t.OAuthAccounts.Lock(ctx, id)
	if err != nil {
		return OAuthAccount{}, accountLookupError(err)
	}
	if t.store.directory != nil {
		a.Active, err = owners.Eligible(ctx, t.store.directory(t.db), id, a.Active)
	}
	return a, err
}

// ByEmail preserves the existing Project account lookup convention.
func (t *oauthTx) ByEmail(ctx context.Context, email string) (OAuthAccount, error) {
	a, err := t.OAuthAccounts.ByEmail(ctx, email)
	return a, accountLookupError(err)
}

// InsertState stores the browser digest alongside the original callback scope.
func (t *oauthTx) InsertState(state oauthflow.StateRecord) error {
	row := oauthState(state)
	return t.db.Create(&row).Error
}

// ClaimState leaves incorrectly bound attempts unconsumed.
func (t *oauthTx) ClaimState(c oauthflow.Claim, now time.Time) (oauthflow.StateRecord, error) {
	var row oauthState
	q := t.db.Model(&oauthState{}).Where("provider = ? AND state = ? AND browser_binding_hash = ? AND app_id = ? AND callback_uri = ? AND used_at IS NULL AND expires_at > ?", c.Provider, c.State, c.BrowserBindingHash, c.AppID, c.CallbackURI, now)
	if c.Principal.AccountID > 0 && c.Principal.SessionID != "" {
		q = q.Where("link_user_id IS NULL OR (link_user_id = ? AND link_session_id = ?)", c.Principal.AccountID, c.Principal.SessionID)
	} else {
		q = q.Where("link_user_id IS NULL")
	}
	result := q.Updates(map[string]any{"used_at": now, "updated_at": now})
	if result.Error != nil {
		return oauthflow.StateRecord{}, result.Error
	}
	if result.RowsAffected != 1 {
		return oauthflow.StateRecord{}, ErrOAuthState
	}
	err := t.db.Where("provider=? AND state=?", c.Provider, c.State).Take(&row).Error
	return oauthflow.StateRecord(row), err
}

// OwnsSession checks both the account and the current session lifetime.
func (t *oauthTx) OwnsSession(p auth.Principal) (bool, error) {
	if t.store.lifetime {
		var n int64
		err := t.db.Table("auth_sessions").Where("id=? AND user_id=? AND revoked_at IS NULL AND expires_at>? AND idle_timeout_ns>=0 AND ((absolute_expires_at IS NULL AND idle_timeout_ns=0) OR expires_at<=absolute_expires_at)", p.SessionID, p.AccountID, time.Now().UTC()).Count(&n).Error
		return n == 1, err
	}
	s := gormsession.New(func() (*gorm.DB, error) { return t.db, nil }, t.store.idle)
	row, err := s.Active(t.db.Statement.Context, p.SessionID)
	if errors.Is(err, gormsession.ErrInactive) {
		return false, nil
	}
	return row.UserID == p.AccountID, err
}

// InsertSession uses the same session projection as password login.
func (t *oauthTx) InsertSession(ctx context.Context, s auth.LoginSession) error {
	return (&loginTx{db: t.db, browser: t.store.browser, lifetime: t.store.lifetime}).InsertSession(ctx, s)
}

// Identity acquires the identity lock only after the account reservation.
func (t *oauthTx) Identity(provider, subject string, lock bool) (oauthflow.Identity, error) {
	// Reserve the SQLite writer before discovery to avoid upgrading a stale snapshot.
	if !lock && t.db.Dialector.Name() == "sqlite" {
		if err := t.db.Exec("UPDATE auth_oauth_states SET id=id WHERE id=0").Error; err != nil {
			return oauthflow.Identity{}, err
		}
	}
	var row OAuthIdentity
	q := t.db.Where("provider=? AND provider_subject=?", provider, subject)
	if lock {
		q = q.Clauses(clause.Locking{Strength: "UPDATE"})
	}
	err := q.Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		err = ErrOAuthIdentityNotFound
	}
	return oauthflow.Identity(row), err
}

// InsertIdentity never transfers a subject already owned by another account.
func (t *oauthTx) InsertIdentity(identity *oauthflow.Identity) error {
	row := OAuthIdentity(*identity)
	result := t.db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "provider"}, {Name: "provider_subject"}}, DoNothing: true}).Create(&row)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrOAuthAlreadyLinked
	}
	*identity = oauthflow.Identity(row)
	return nil
}

// UpdateIdentity updates only mutable provider facts under the owner lock.
func (t *oauthTx) UpdateIdentity(row oauthflow.Identity) error {
	result := t.db.Model(&OAuthIdentity{}).Where("id=? AND user_id=? AND provider=? AND provider_subject=?", row.ID, row.UserID, row.Provider, row.ProviderSubject).Updates(map[string]any{
		"provider_email": row.ProviderEmail, "provider_email_verified": row.ProviderEmailVerified, "provider_username": row.ProviderUsername, "provider_display_name": row.ProviderDisplayName, "provider_avatar_url": row.ProviderAvatarURL, "last_login_at": row.LastLoginAt, "updated_at": row.UpdatedAt})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		// MySQL can report unchanged rows at stored timestamp precision.
		current, err := t.Identity(row.Provider, row.ProviderSubject, true)
		if err != nil {
			return err
		}
		if current.ID != row.ID || current.UserID != row.UserID {
			return ErrOAuthAlreadyLinked
		}
	}
	return nil
}

// IdentityCount checks remaining methods while the account is locked.
func (t *oauthTx) IdentityCount(id int64) (int64, error) {
	var n int64
	err := t.db.Model(&OAuthIdentity{}).Where("user_id=?", id).Count(&n).Error
	return n, err
}

// DeleteIdentity guards ownership again at removal.
func (t *oauthTx) DeleteIdentity(id, owner int64) error {
	r := t.db.Where("id=? AND user_id=?", id, owner).Delete(&OAuthIdentity{})
	if r.Error != nil {
		return r.Error
	}
	if r.RowsAffected != 1 {
		return ErrOAuthIdentityNotFound
	}
	return nil
}

// Identities exposes only metadata associated with the requested account.
func (t *oauthTx) Identities(id int64) ([]oauthflow.Identity, error) {
	var rows []oauthflow.Identity
	err := t.db.Table("auth_identities").Where("user_id=?", id).Order("provider ASC, created_at ASC").Find(&rows).Error
	return rows, err
}

package authgorm

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// OAuthIdentity maps the existing provider-subject linkage without persisting provider credentials.
// UserID is the Project's account ID; Provider and ProviderSubject form the immutable external key.
type OAuthIdentity struct {
	ID                    int64 `gorm:"primaryKey"`
	UserID                int64
	Provider              string `gorm:"uniqueIndex:idx_auth_identities_provider_subject"`
	ProviderSubject       string `gorm:"uniqueIndex:idx_auth_identities_provider_subject"`
	ProviderEmail         string
	ProviderEmailVerified bool
	ProviderUsername      string
	ProviderDisplayName   string
	ProviderAvatarURL     string
	LastLoginAt           *time.Time
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

// TableName retains the existing identity schema and its unique provider-subject constraint.
func (OAuthIdentity) TableName() string { return "auth_identities" }

// Complete consumes state once, resolves the provider outside storage transactions, and commits all local changes together.
// Failure after the state claim requires a new authorization flow, including provider and infrastructure failures.
func (flows *OAuth) Complete(ctx context.Context, provider oauth.Provider, input OAuthCompleteInput) (OAuthResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return OAuthResult{}, err
	}
	if !provider.Enabled() {
		return OAuthResult{}, oauth.ErrDisabled
	}
	db, err := flows.open()
	if err != nil {
		return OAuthResult{}, err
	}
	state, err := flows.claim(ctx, db, provider, input)
	if err != nil {
		return OAuthResult{}, err
	}
	identity, err := provider.ResolveIdentity(ctx, oauth.Callback{Code: strings.TrimSpace(input.Code), State: state.State, RedirectURI: state.CallbackURI, CodeVerifier: state.CodeVerifier, Nonce: state.Nonce})
	if err != nil {
		return OAuthResult{}, err
	}
	identity.Provider = strings.ToLower(strings.TrimSpace(identity.Provider))
	if identity.Provider == "" {
		identity.Provider = state.Provider
	}
	identity.Subject = strings.TrimSpace(identity.Subject)
	identity.Email = strings.ToLower(strings.TrimSpace(identity.Email))
	if identity.Provider != state.Provider || identity.Subject == "" {
		return OAuthResult{}, oauth.ErrInvalidIdentity
	}
	if identity.Email == "" {
		identity.EmailVerified = false
	}
	var result OAuthResult
	err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Reserve a write before reads so independent SQLite pools never upgrade stale read snapshots.
		if err := tx.Model(&oauthState{}).Where("id = ?", state.ID).UpdateColumn("updated_at", time.Now().UTC()).Error; err != nil {
			return err
		}
		if state.LinkUserID != nil {
			account, err := flows.lockPrincipal(ctx, tx, input.Principal)
			if err != nil {
				return err
			}
			if account.ID != *state.LinkUserID || input.Principal.SessionID != state.LinkSessionID {
				return ErrOAuthUnauthorized
			}
			linked, err := flows.linkIdentity(ctx, tx, account, identity)
			if err != nil {
				return err
			}
			result = OAuthResult{AccountID: account.ID, Identity: linked, RedirectTo: state.RedirectTo, Linked: true}
			return nil
		}
		var err error
		result, err = flows.resolveIdentity(ctx, tx, identity, input, true)
		result.RedirectTo = state.RedirectTo
		return err
	})
	if err != nil {
		return OAuthResult{}, err
	}
	return result, nil
}

// resolveIdentity keeps eligibility, identity refresh, account admission and optional session creation in one transaction.
func (flows *OAuth) resolveIdentity(ctx context.Context, tx *gorm.DB, identity oauth.Identity, input OAuthCompleteInput, session bool) (OAuthResult, error) {
	accounts := flows.bind(tx)
	row, err := readOAuthIdentity(ctx, tx, identity.Provider, identity.Subject, false)
	var account OAuthAccount
	created := false
	now := time.Now().UTC()
	if err == nil {
		account, err = accounts.Lock(ctx, row.UserID)
		if oauthMissing(err) {
			return OAuthResult{}, ErrOAuthUnauthorized
		}
		if err != nil {
			return OAuthResult{}, err
		}
		current, err := readOAuthIdentity(ctx, tx, identity.Provider, identity.Subject, true)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return OAuthResult{}, ErrOAuthIdentityNotFound
		}
		if err != nil {
			return OAuthResult{}, err
		}
		if current.ID != row.ID || current.UserID != account.ID {
			return OAuthResult{}, ErrOAuthAlreadyLinked
		}
		row = current
	} else if errors.Is(err, gorm.ErrRecordNotFound) {
		if identity.Email != "" {
			_, err := accounts.ByEmail(ctx, identity.Email)
			if err == nil {
				return OAuthResult{}, ErrOAuthLinkRequired
			}
			if !oauthMissing(err) {
				return OAuthResult{}, err
			}
		}
		if !flows.options.AllowSignup {
			return OAuthResult{}, ErrOAuthSignupDisabled
		}
		account, err = accounts.Create(ctx, identity, now)
		if err != nil {
			return OAuthResult{}, err
		}
		if account.ID <= 0 {
			return OAuthResult{}, ErrInvalidAccountID
		}
		createdID := account.ID
		account, err = accounts.Lock(ctx, createdID)
		if err != nil {
			return OAuthResult{}, err
		}
		if account.ID != createdID {
			return OAuthResult{}, ErrInvalidAccountID
		}
		created = true
	} else {
		return OAuthResult{}, err
	}
	if !account.Active {
		return OAuthResult{}, ErrOAuthUnauthorized
	}
	if created {
		row = oauthIdentitySnapshot(account.ID, identity, now)
		insert := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "provider"}, {Name: "provider_subject"}}, DoNothing: true}).Create(&row)
		if insert.Error != nil {
			return OAuthResult{}, insert.Error
		}
		if insert.RowsAffected != 1 {
			return OAuthResult{}, ErrOAuthAlreadyLinked
		}
	} else if err := refreshOAuthIdentity(ctx, tx, &row, identity, now); err != nil {
		return OAuthResult{}, err
	}
	if identity.EmailVerified && identity.Email != "" && strings.EqualFold(identity.Email, account.Email) {
		if err := accounts.VerifyEmail(ctx, account.ID, identity.Email, now); err != nil {
			return OAuthResult{}, err
		}
	}
	if !session {
		return OAuthResult{AccountID: account.ID, Identity: row, Created: created}, nil
	}
	if err := accounts.RecordLogin(ctx, account.ID, now); err != nil {
		return OAuthResult{}, err
	}
	createdSession, refresh, err := flows.createOAuthSession(ctx, tx, account.ID, gormsession.Client{UserAgent: strings.TrimSpace(input.UserAgent), IPAddress: normalizeLoginIP(input.IPAddress)})
	if err != nil {
		return OAuthResult{}, err
	}
	return OAuthResult{AccountID: account.ID, Identity: row, Created: created, Login: auth.LoginResult{AccountID: account.ID, Username: account.Username, Refresh: refresh, ExpiresAt: createdSession.ExpiresAt}}, nil
}

// linkIdentity never transfers an existing subject to another account or auto-links by email.
func (flows *OAuth) linkIdentity(ctx context.Context, tx *gorm.DB, account OAuthAccount, identity oauth.Identity) (OAuthIdentity, error) {
	now := time.Now().UTC()
	row, err := readOAuthIdentity(ctx, tx, identity.Provider, identity.Subject, true)
	if err == nil {
		if row.UserID != account.ID {
			return OAuthIdentity{}, ErrOAuthAlreadyLinked
		}
		if err := refreshOAuthIdentity(ctx, tx, &row, identity, now); err != nil {
			return OAuthIdentity{}, err
		}
	} else if errors.Is(err, gorm.ErrRecordNotFound) {
		row = oauthIdentitySnapshot(account.ID, identity, now)
		insert := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "provider"}, {Name: "provider_subject"}}, DoNothing: true}).Create(&row)
		if insert.Error != nil {
			return OAuthIdentity{}, insert.Error
		}
		if insert.RowsAffected != 1 {
			return OAuthIdentity{}, ErrOAuthAlreadyLinked
		}
	} else {
		return OAuthIdentity{}, err
	}
	if identity.EmailVerified && identity.Email != "" && strings.EqualFold(identity.Email, account.Email) {
		if err := flows.bind(tx).VerifyEmail(ctx, account.ID, identity.Email, now); err != nil {
			return OAuthIdentity{}, err
		}
	}
	return row, nil
}

// Identities lists linkage metadata only after checking current account and session ownership.
func (flows *OAuth) Identities(ctx context.Context, principal auth.Principal) ([]OAuthIdentity, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	db, err := flows.open()
	if err != nil {
		return nil, err
	}
	var rows []OAuthIdentity
	err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if _, err := flows.lockPrincipal(ctx, tx, principal); err != nil {
			return err
		}
		return tx.Where("user_id = ?", principal.AccountID).Order("provider ASC, created_at ASC").Find(&rows).Error
	})
	if err != nil {
		return nil, err
	}
	return rows, nil
}

// Unlink preserves at least one usable sign-in method while serializing with every account identity mutation.
func (flows *OAuth) Unlink(ctx context.Context, principal auth.Principal, provider, subject string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	db, err := flows.open()
	if err != nil {
		return err
	}
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		account, err := flows.lockPrincipal(ctx, tx, principal)
		if err != nil {
			return err
		}
		return unlinkOAuthIdentity(ctx, tx, account, provider, subject)
	})
}

// unlinkOAuthIdentity requires the caller to hold the owning account write lock.
func unlinkOAuthIdentity(ctx context.Context, tx *gorm.DB, account OAuthAccount, provider, subject string) error {
	row, err := readOAuthIdentity(ctx, tx, strings.ToLower(strings.TrimSpace(provider)), strings.TrimSpace(subject), true)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrOAuthIdentityNotFound
	}
	if err != nil {
		return err
	}
	if row.UserID != account.ID {
		return ErrOAuthUnauthorized
	}
	var count int64
	if err := tx.Model(&OAuthIdentity{}).Where("user_id = ?", account.ID).Count(&count).Error; err != nil {
		return err
	}
	if count <= 1 && !account.HasLocalPassword {
		return ErrOAuthLastAuthMethod
	}
	result := tx.Where("id = ? AND user_id = ?", row.ID, account.ID).Delete(&OAuthIdentity{})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrOAuthIdentityNotFound
	}
	return nil
}

// readOAuthIdentity optionally performs a current locking read after the owning account lock is acquired.
func readOAuthIdentity(ctx context.Context, tx *gorm.DB, provider, subject string, lock bool) (OAuthIdentity, error) {
	var row OAuthIdentity
	query := tx.WithContext(ctx).Where("provider = ? AND provider_subject = ?", provider, subject)
	if lock {
		query = query.Clauses(clause.Locking{Strength: "UPDATE"})
	}
	err := query.Take(&row).Error
	return row, err
}

// oauthIdentitySnapshot excludes access tokens, refresh credentials and raw provider profiles from storage.
func oauthIdentitySnapshot(accountID int64, identity oauth.Identity, now time.Time) OAuthIdentity {
	return OAuthIdentity{UserID: accountID, Provider: identity.Provider, ProviderSubject: identity.Subject, ProviderEmail: identity.Email, ProviderEmailVerified: identity.EmailVerified, ProviderUsername: strings.TrimSpace(identity.Username), ProviderDisplayName: strings.TrimSpace(identity.DisplayName), ProviderAvatarURL: strings.TrimSpace(identity.AvatarURL), LastLoginAt: &now, CreatedAt: now, UpdatedAt: now}
}

// refreshOAuthIdentity updates display facts without permitting ownership or external key changes.
func refreshOAuthIdentity(ctx context.Context, tx *gorm.DB, row *OAuthIdentity, identity oauth.Identity, now time.Time) error {
	values := oauthIdentitySnapshot(row.UserID, identity, now)
	result := tx.WithContext(ctx).Model(&OAuthIdentity{}).Where("id = ? AND user_id = ? AND provider = ? AND provider_subject = ?", row.ID, row.UserID, row.Provider, row.ProviderSubject).Updates(map[string]any{"provider_email": values.ProviderEmail, "provider_email_verified": values.ProviderEmailVerified, "provider_username": values.ProviderUsername, "provider_display_name": values.ProviderDisplayName, "provider_avatar_url": values.ProviderAvatarURL, "last_login_at": now, "updated_at": now})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		// MySQL can report unchanged rows at stored timestamp precision. Confirm ownership explicitly.
		current, err := readOAuthIdentity(ctx, tx, row.Provider, row.ProviderSubject, true)
		if err != nil {
			return err
		}
		if current.ID != row.ID || current.UserID != row.UserID {
			return ErrOAuthAlreadyLinked
		}
	}
	values.ID = row.ID
	values.CreatedAt = row.CreatedAt
	*row = values
	return nil
}

// oauthMissing normalizes the missing-account conventions supported by stock and custom bindings.
func oauthMissing(err error) bool {
	return errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, auth.ErrAccountNotFound)
}

// firstOAuthValue supplies display fallbacks without modifying the provider's identity key.
func firstOAuthValue(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

// providerUsername preserves the generated account's ASCII username normalization and fallback order.
func providerUsername(identity oauth.Identity) string {
	values := []string{identity.Username}
	if local, _, ok := strings.Cut(identity.Email, "@"); ok {
		values = append(values, local)
	}
	values = append(values, identity.DisplayName, identity.Provider+" "+identity.Subject, "user")
	for _, value := range values {
		if normalized := normalizeOAuthUsername(value); normalized != "" {
			return normalized
		}
	}
	return "user"
}

// normalizeOAuthUsername preserves the generated username character and separator rules.
func normalizeOAuthUsername(value string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(value)) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "_") {
			b.WriteByte('_')
		}
		if b.Len() >= 160 {
			break
		}
	}
	return strings.Trim(b.String(), "_")
}

// providerFallbackEmail retains the reserved .oauth.invalid address convention for provider-only accounts.
func providerFallbackEmail(identity oauth.Identity) string {
	local := normalizeOAuthUsername(identity.Provider + " " + identity.Subject)
	if local == "" {
		local = fmt.Sprintf("user_%s", oauthBindingDigest(identity.Provider + ":" + identity.Subject)[:16])
	}
	return local + "@" + normalizeOAuthUsername(identity.Provider) + ".oauth.invalid"
}

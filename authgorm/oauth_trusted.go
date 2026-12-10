package authgorm

import (
	"context"
	"strings"

	"github.com/goforj/auth/oauth"
	"gorm.io/gorm"
)

// TrustedOAuth is a privileged server-side integration surface for already-authorized operations.
// It does not establish browser state or account ownership. Never expose its account-ID methods
// directly to a public handler. Browser callbacks must use OAuth.Begin and OAuth.Complete.
type TrustedOAuth struct{ flows *OAuth }

// Trusted selects explicit trusted composition for compatibility with existing server-side workflows.
func (flows *OAuth) Trusted() TrustedOAuth { return TrustedOAuth{flows: flows} }

// Provision commits an already-verified external identity and any admitted account without creating a session.
// The caller must have authenticated the provider identity; email equality never establishes ownership.
func (trusted TrustedOAuth) Provision(ctx context.Context, identity oauth.Identity) (OAuthResult, error) {
	return trusted.persistIdentity(ctx, identity, OAuthCompleteInput{}, false)
}

// Authenticate resolves a configured provider outside transactions and commits a verified account session.
// The caller owns any state and browser proof required for its non-HTTP integration.
func (trusted TrustedOAuth) Authenticate(ctx context.Context, provider oauth.Provider, callback oauth.Callback, userAgent, ipAddress string) (OAuthResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !provider.Enabled() {
		return OAuthResult{}, oauth.ErrDisabled
	}
	identity, err := provider.ResolveIdentity(ctx, callback)
	if err != nil {
		return OAuthResult{}, err
	}
	expected := strings.ToLower(strings.TrimSpace(provider.Name()))
	if identity.Provider == "" {
		identity.Provider = expected
	}
	if strings.ToLower(strings.TrimSpace(identity.Provider)) != expected {
		return OAuthResult{}, oauth.ErrInvalidIdentity
	}
	return trusted.persistIdentity(ctx, identity, OAuthCompleteInput{UserAgent: userAgent, IPAddress: ipAddress}, true)
}

// persistIdentity shares account admission and transaction behavior without manufacturing browser state.
func (trusted TrustedOAuth) persistIdentity(ctx context.Context, identity oauth.Identity, input OAuthCompleteInput, session bool) (OAuthResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var err error
	identity, err = normalizeOAuthIdentity(identity)
	if err != nil {
		return OAuthResult{}, err
	}
	db, err := trusted.flows.open()
	if err != nil {
		return OAuthResult{}, err
	}
	var result OAuthResult
	err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// A write reservation prevents SQLite snapshot upgrades before discovering a new account ID.
		if err := tx.Exec("UPDATE auth_oauth_states SET id = id WHERE id = 0").Error; err != nil {
			return err
		}
		result, err = trusted.flows.resolveIdentity(ctx, tx, identity, input, session)
		return err
	})
	if err != nil {
		return OAuthResult{}, err
	}
	return result, nil
}

// LinkAccount explicitly attaches a verified external identity after the trusted caller authorizes the account.
// Browser-facing linking must use OAuth.Complete to prove the original account and session.
func (trusted TrustedOAuth) LinkAccount(ctx context.Context, accountID int64, identity oauth.Identity) (OAuthIdentity, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var err error
	identity, err = normalizeOAuthIdentity(identity)
	if err != nil {
		return OAuthIdentity{}, err
	}
	db, err := trusted.flows.open()
	if err != nil {
		return OAuthIdentity{}, err
	}
	var result OAuthIdentity
	err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		account, err := trusted.flows.bind(tx).Lock(ctx, accountID)
		if oauthMissing(err) {
			return ErrOAuthUnauthorized
		}
		if err != nil {
			return err
		}
		if account.ID != accountID || !account.Active {
			return ErrOAuthUnauthorized
		}
		result, err = trusted.flows.linkIdentity(ctx, tx, account, identity)
		return err
	})
	if err != nil {
		return OAuthIdentity{}, err
	}
	return result, nil
}

// UnlinkAccount removes a method for an account whose management the caller has already authorized.
// The account write lock still protects the last usable sign-in method from concurrent removals.
func (trusted TrustedOAuth) UnlinkAccount(ctx context.Context, accountID int64, provider, subject string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	db, err := trusted.flows.open()
	if err != nil {
		return err
	}
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		account, err := trusted.flows.bind(tx).Lock(ctx, accountID)
		if oauthMissing(err) {
			return ErrOAuthUnauthorized
		}
		if err != nil {
			return err
		}
		if account.ID != accountID {
			return ErrOAuthUnauthorized
		}
		return unlinkOAuthIdentity(ctx, tx, account, provider, subject)
	})
}

// AccountIdentities lists linkage metadata for trusted operator or Project composition.
// Public handlers must use OAuth.Identities with a verified principal instead.
func (trusted TrustedOAuth) AccountIdentities(ctx context.Context, accountID int64) ([]OAuthIdentity, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	db, err := trusted.flows.open()
	if err != nil {
		return nil, err
	}
	var rows []OAuthIdentity
	if err := db.WithContext(ctx).Where("user_id = ?", accountID).Order("provider ASC, created_at ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// normalizeOAuthIdentity validates the already-verified key without accepting provider tokens as local credentials.
func normalizeOAuthIdentity(identity oauth.Identity) (oauth.Identity, error) {
	identity.Provider = strings.ToLower(strings.TrimSpace(identity.Provider))
	identity.Subject = strings.TrimSpace(identity.Subject)
	identity.Email = strings.ToLower(strings.TrimSpace(identity.Email))
	if identity.Provider == "" || identity.Subject == "" {
		return oauth.Identity{}, oauth.ErrInvalidIdentity
	}
	if identity.Email == "" {
		identity.EmailVerified = false
	}
	return identity, nil
}

// String prevents trusted integration diagnostics from traversing account-binding closures.
func (TrustedOAuth) String() string { return "authgorm.TrustedOAuth{redacted}" }

// GoString prevents trusted integration diagnostics from traversing account-binding closures.
func (TrustedOAuth) GoString() string { return "authgorm.TrustedOAuth{redacted}" }

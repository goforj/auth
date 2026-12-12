package authgorm

import (
	"context"

	"github.com/goforj/auth/oauth"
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
	r, err := trusted.flows.flow().Trusted().Provision(ctx, identity)
	return legacyResult(r), err
}

// Authenticate resolves a configured provider outside transactions and commits a verified account session.
// The caller owns any state and browser proof required for its non-HTTP integration.
func (trusted TrustedOAuth) Authenticate(ctx context.Context, provider oauth.Provider, callback oauth.Callback, userAgent, ipAddress string) (OAuthResult, error) {
	r, err := trusted.flows.flow().Trusted().Authenticate(ctx, provider, callback, userAgent, ipAddress)
	return legacyResult(r), err
}

// LinkAccount explicitly attaches a verified external identity after the trusted caller authorizes the account.
// Browser-facing linking must use OAuth.Complete to prove the original account and session.
func (trusted TrustedOAuth) LinkAccount(ctx context.Context, accountID int64, identity oauth.Identity) (OAuthIdentity, error) {
	r, err := trusted.flows.flow().Trusted().LinkAccount(ctx, accountID, identity)
	return OAuthIdentity(r), err
}

// UnlinkAccount removes a method for an account whose management the caller has already authorized.
// The account write lock still protects the last usable sign-in method from concurrent removals.
func (trusted TrustedOAuth) UnlinkAccount(ctx context.Context, accountID int64, provider, subject string) error {
	return trusted.flows.flow().Trusted().UnlinkAccount(ctx, accountID, provider, subject)
}

// AccountIdentities lists linkage metadata for trusted operator or Project composition.
// Public handlers must use OAuth.Identities with a verified principal instead.
func (trusted TrustedOAuth) AccountIdentities(ctx context.Context, accountID int64) ([]OAuthIdentity, error) {
	rows, err := trusted.flows.flow().Trusted().AccountIdentities(ctx, accountID)
	return legacyIdentities(rows), err
}

// String prevents trusted integration diagnostics from traversing account-binding closures.
func (TrustedOAuth) String() string { return "authgorm.TrustedOAuth{redacted}" }

// GoString prevents trusted integration diagnostics from traversing account-binding closures.
func (TrustedOAuth) GoString() string { return "authgorm.TrustedOAuth{redacted}" }

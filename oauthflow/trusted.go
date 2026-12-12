package oauthflow

import (
	"context"
	"strings"

	"github.com/goforj/auth/oauth"
)

// Trusted is a privileged server-side integration surface for already-authorized operations.
// It does not establish browser state or account ownership. Never expose its account-ID methods
// directly to a public handler. Browser callbacks must use Flow.Begin and Flow.Complete.
type Trusted struct{ flows *Flow }

// Trusted selects explicit trusted composition for compatibility with existing server-side workflows.
func (flows *Flow) Trusted() Trusted { return Trusted{flows: flows} }

// Provision commits an already-verified external identity and any admitted account without creating a session.
// The caller must have authenticated the provider identity; email equality never establishes ownership.
func (trusted Trusted) Provision(ctx context.Context, identity oauth.Identity) (Result, error) {
	return trusted.persistIdentity(ctx, identity, CompleteInput{}, false)
}

// Authenticate resolves a configured provider outside transactions and commits a verified account session.
// The caller owns any state and browser proof required for its non-HTTP integration.
func (trusted Trusted) Authenticate(ctx context.Context, provider oauth.Provider, callback oauth.Callback, userAgent, ipAddress string) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !provider.Enabled() {
		return Result{}, oauth.ErrDisabled
	}
	identity, err := provider.ResolveIdentity(ctx, callback)
	if err != nil {
		return Result{}, err
	}
	expected := strings.ToLower(strings.TrimSpace(provider.Name()))
	if identity.Provider == "" {
		identity.Provider = expected
	}
	if strings.ToLower(strings.TrimSpace(identity.Provider)) != expected {
		return Result{}, oauth.ErrInvalidIdentity
	}
	return trusted.persistIdentity(ctx, identity, CompleteInput{UserAgent: userAgent, IPAddress: ipAddress}, true)
}

// persistIdentity shares account admission and transaction behavior without manufacturing browser state.
func (trusted Trusted) persistIdentity(ctx context.Context, identity oauth.Identity, input CompleteInput, session bool) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var err error
	identity, err = normalizeOAuthIdentity(identity)
	if err != nil {
		return Result{}, err
	}
	var result Result
	err = trusted.flows.store.WithinOAuth(ctx, func(tx Tx) error {
		result, err = trusted.flows.resolveIdentity(ctx, tx, identity, input, session)
		return err
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

// LinkAccount explicitly attaches a verified external identity after the trusted caller authorizes the account.
// Browser-facing linking must use Flow.Complete to prove the original account and session.
func (trusted Trusted) LinkAccount(ctx context.Context, accountID int64, identity oauth.Identity) (Identity, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var err error
	identity, err = normalizeOAuthIdentity(identity)
	if err != nil {
		return Identity{}, err
	}
	var result Identity
	err = trusted.flows.store.WithinOAuth(ctx, func(tx Tx) error {
		account, err := tx.Lock(ctx, accountID)
		if oauthMissing(err) {
			return ErrUnauthorized
		}
		if err != nil {
			return err
		}
		if account.ID != accountID || !account.Active {
			return ErrUnauthorized
		}
		result, err = trusted.flows.linkIdentity(ctx, tx, account, identity)
		return err
	})
	if err != nil {
		return Identity{}, err
	}
	return result, nil
}

// UnlinkAccount removes a method for an account whose management the caller has already authorized.
// The account write lock still protects the last usable sign-in method from concurrent removals.
func (trusted Trusted) UnlinkAccount(ctx context.Context, accountID int64, provider, subject string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return trusted.flows.store.WithinOAuth(ctx, func(tx Tx) error {
		account, err := tx.Lock(ctx, accountID)
		if oauthMissing(err) {
			return ErrUnauthorized
		}
		if err != nil {
			return err
		}
		if account.ID != accountID {
			return ErrUnauthorized
		}
		return unlinkOAuthIdentity(tx, account, provider, subject)
	})
}

// AccountIdentities lists linkage metadata for trusted operator or Project composition.
// Public handlers must use Flow.Identities with a verified principal instead.
func (trusted Trusted) AccountIdentities(ctx context.Context, accountID int64) ([]Identity, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var rows []Identity
	err := trusted.flows.store.WithinOAuth(ctx, func(tx Tx) error {
		var err error
		rows, err = tx.Identities(accountID)
		return err
	})
	if err != nil {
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
func (Trusted) String() string { return "oauthflow.Trusted{redacted}" }

// GoString prevents trusted integration diagnostics from traversing account-binding closures.
func (Trusted) GoString() string { return "oauthflow.Trusted{redacted}" }

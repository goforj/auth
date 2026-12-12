// Package oauthflow coordinates provider callbacks, account admission and explicit linking.
package oauthflow

import (
	"context"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/session"
)

// Store runs each callback exactly once, rolling back on error and reporting commit failures.
type Store interface {
	WithinOAuth(context.Context, func(Tx) error) error
}

// Claim binds a single callback to its initiating browser, App and optional link owner.
type Claim struct {
	Provider, State, BrowserBindingHash, AppID, CallbackURI string
	Principal                                               auth.Principal
}

// Tx uses one transaction for the account, provider identity and session writes.
type Tx interface {
	Accounts
	InsertState(StateRecord) error
	// ClaimState consumes an unexpired, unused state matching every supplied binding.
	// Return the original bindings for exact comparison or ErrState on a miss.
	ClaimState(Claim, time.Time) (StateRecord, error)
	OwnsSession(auth.Principal) (bool, error)
	// Identity returns ErrIdentityNotFound on a miss and locks only after the account lock.
	Identity(provider, subject string, lock bool) (Identity, error)
	InsertIdentity(*Identity) error
	UpdateIdentity(Identity) error
	IdentityCount(accountID int64) (int64, error)
	DeleteIdentity(id, accountID int64) error
	Identities(accountID int64) ([]Identity, error)
	InsertSession(context.Context, auth.LoginSession) error
}

// CompleteBrowser signs inside the login transaction and returns no credentials for a link.
func (f *Flow) CompleteBrowser(ctx context.Context, provider oauth.Provider, input CompleteInput, signer auth.AccessCredentials, accessTTL time.Duration) (Result, session.TokenPair, error) {
	var pair session.TokenPair
	result, err := f.CompletePrepared(ctx, provider, input, func(_ Tx, r auth.LoginResult) error {
		var err error
		pair, err = r.Sign(signer, accessTTL)
		return err
	})
	if err != nil {
		return Result{}, session.TokenPair{}, err
	}
	return result, pair, nil
}

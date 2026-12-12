package authgorm

import (
	"context"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/oauthflow"
	"github.com/goforj/auth/session"
	"gorm.io/gorm"
)

// WithBrowserSessions selects optional browser session metadata after its forward migration is applied.
// The returned copy preserves the original lifecycle's compatibility with existing session schemas.
func (flows *OAuth) WithBrowserSessions(idle time.Duration) *OAuth {
	copy := *flows
	copy.browserSessions = true
	copy.options.SessionIdleTTL = idle
	return &copy
}

// CompleteBrowser signs a provider login before committing account, identity and session writes.
// An optional prepare callback can read the provisional profile through tx, as in AuthenticateBrowser.
// A nonpositive access TTL selects 15 minutes. A link skips preparation and signing and returns
// an empty pair. Keep the current cookies when result.Linked is true.
// A claimed state remains consumed on failure. Start a fresh flow to retry.
func (flows *OAuth) CompleteBrowser(ctx context.Context, provider oauth.Provider, input OAuthCompleteInput, signer AccessCredentials, accessTTL time.Duration, prepare func(*gorm.DB, auth.Principal) error) (OAuthResult, session.TokenPair, error) {
	var pair session.TokenPair
	sign := prepareBrowserLogin(signer, accessTTL, prepare, &pair)
	r, err := flows.flow().CompletePrepared(ctx, provider, oauthflow.CompleteInput(input), func(tx oauthflow.Tx, login auth.LoginResult) error { return sign(tx.(*oauthTx).db, login) })
	result := legacyResult(r)
	if err != nil {
		return OAuthResult{}, session.TokenPair{}, err
	}
	if !result.Linked {
		pair.RefreshToken = result.Login.Refresh.Encode()
	}
	return result, pair, nil
}

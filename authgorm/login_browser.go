package authgorm

import (
	"context"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/session"
	"gorm.io/gorm"
)

// WithBrowserSessions selects optional browser state for Projects that have applied its forward migration.
// The returned copy leaves the original authenticator and its legacy-schema behavior unchanged.
// The idle limit is checked on subsequent reads and has no effect on initial issuance.
func (login *LocalAuthentication) WithBrowserSessions(_ time.Duration) *LocalAuthentication {
	copy := *login
	copy.browserSessions = true
	return &copy
}

// BrowserLogin returns a login callback for authweb that exposes only the username.
// Signing runs inside the login transaction. The callback returns tokens only after commit.
// A nonpositive access TTL uses the same 15-minute default as NewBrowserAuthentication.
func (login *LocalAuthentication) BrowserLogin(signer AccessCredentials, accessTTL time.Duration) func(context.Context, auth.LoginInput) (string, session.TokenPair, error) {
	return func(ctx context.Context, input auth.LoginInput) (string, session.TokenPair, error) {
		return login.AuthenticateBrowser(ctx, input, signer, accessTTL, nil)
	}
}

// AuthenticateBrowser signs a local login and optionally prepares a Project profile in the same transaction.
// The prepare callback receives a provisional identity after the session insert. Use only the supplied
// transaction for database work. Publish the profile only after this method returns without error.
// Returning an error rolls back the account, session, and all other participating writes.
func (login *LocalAuthentication) AuthenticateBrowser(ctx context.Context, input auth.LoginInput, signer AccessCredentials, accessTTL time.Duration, prepare func(*gorm.DB, auth.Principal) error) (string, session.TokenPair, error) {
	var pair session.TokenPair
	result, err := login.authenticate(ctx, input, prepareBrowserLogin(signer, accessTTL, prepare, &pair))
	if err != nil {
		return "", session.TokenPair{}, err
	}
	pair.RefreshToken = result.Refresh.Encode()
	return result.Username, pair, nil
}

// prepareBrowserLogin shares profile preparation and signing across local and provider sign-in.
// The caller withholds the provisional pair until the transaction commits.
func prepareBrowserLogin(signer AccessCredentials, accessTTL time.Duration, prepare func(*gorm.DB, auth.Principal) error, pair *session.TokenPair) func(*gorm.DB, auth.LoginResult) error {
	return func(tx *gorm.DB, account auth.LoginResult) error {
		principal := auth.Principal{AccountID: account.AccountID, SessionID: account.Refresh.SessionID()}
		if prepare != nil {
			if err := prepare(tx, principal); err != nil {
				return err
			}
		}
		var err error
		*pair, err = signAccess(signer, accessTTL, principal.AccountID, account.Username, principal.SessionID, account.ExpiresAt)
		return err
	}
}

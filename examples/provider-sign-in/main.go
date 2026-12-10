// Package main links a provider to Alice's account and signs her in with that identity.
package main

import (
	"context"
	"fmt"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/examples/internal/demo"
	"github.com/goforj/auth/session"
	"gorm.io/gorm"
)

// main runs both browser flows with a local stand-in for the provider.
func main() { demo.Run(run, demo.Accounts, demo.OAuthStates) }

// run starts with a password session. The second sign-in uses only the linked provider.
func run(ctx context.Context, db *gorm.DB) error {
	open := func() (*gorm.DB, error) { return db, nil }
	if err := db.AutoMigrate(&authgorm.OAuthIdentity{}); err != nil {
		return err
	}
	// example:oauth
	flows, err := authgorm.NewOAuth(open, authgorm.DefaultOAuthAccounts, authgorm.OAuthOptions{
		AppID: "example", AllowSignup: false,
		CallbackURI: func(name string) string { return "https://app.example.test/auth/" + name + "/callback" },
	})
	if err != nil {
		return err
	}
	// example:end-oauth
	const idle = 30 * time.Minute
	flows = flows.WithBrowserSessions(idle)
	signer, err := demo.Signer()
	if err != nil {
		return err
	}
	browser := authgorm.NewBrowserAuthentication(open, authgorm.DefaultBrowserAccounts(db), signer,
		authgorm.BrowserPolicy{IdleTTL: idle})
	account := auth.LocalCredentials{Username: "alice", Email: "alice@example.test", Password: "example-only password", Active: true}
	enrollment := authgorm.NewEnrollment(open, auth.PasswordPolicy{MinLength: 12})
	if _, err := enrollment.CreateLocal(ctx, account, authgorm.CreateAccount); err != nil {
		return err
	}
	login := authgorm.NewLocalAuthentication(open, authgorm.DefaultLocalAccounts, auth.LoginPolicy{}).WithBrowserSessions(idle)
	local, err := login.Authenticate(ctx, auth.LoginInput{Login: account.Email, Password: account.Password})
	if err != nil {
		return err
	}
	tokens, err := demo.Tokens(signer, local, 15*time.Minute)
	if err != nil {
		return err
	}

	// These two requests carry Alice's original session cookies.
	current := func() (auth.Principal, error) {
		result, err := browser.Authenticate(ctx, tokens.AccessToken, tokens.RefreshToken, session.Client{})
		return result.Principal, err
	}
	provider := &fakeProvider{}
	if err := linkAccount(ctx, flows, provider, current); err != nil {
		return err
	}

	// Returning users can sign in with a linked identity while public signup is closed.
	start, err := flows.Begin(ctx, provider, authgorm.OAuthStartInput{})
	if err != nil {
		return err
	}
	callback, err := provider.roundTrip(start)
	if err != nil {
		return err
	}
	result, err := flows.Complete(ctx, provider, callback)
	if err != nil {
		return err
	}
	issued, err := demo.Tokens(signer, result.Login, 15*time.Minute)
	if err != nil {
		return err
	}
	// example:browser-account
	verified, err := browser.Authenticate(ctx, issued.AccessToken, issued.RefreshToken, session.Client{})
	if err != nil {
		return err
	}
	fmt.Println("Signed in with provider:", verified.PublicProfile().Username)
	// Signed in with provider: alice
	// example:end-browser-account
	// example:connections
	identities, err := flows.Identities(ctx, verified.Principal)
	if err != nil {
		return err
	}
	for _, identity := range identities {
		fmt.Println("Connected provider:", identity.Provider)
	}
	// Connected provider: offline
	// example:end-connections
	// example:unlink
	if err := flows.Unlink(ctx, verified.Principal, result.Identity.Provider, result.Identity.ProviderSubject); err != nil {
		return err
	}
	fmt.Println("Provider disconnected")
	// Provider disconnected
	// example:end-unlink
	return nil
}

// linkAccount verifies the current browser session on both the link request and its callback.
func linkAccount(ctx context.Context, flows *authgorm.OAuth, provider *fakeProvider, current func() (auth.Principal, error)) error {
	owner, err := current()
	if err != nil {
		return err
	}
	// example:begin-link
	start, err := flows.Begin(ctx, provider, authgorm.OAuthStartInput{Link: &owner})
	if err != nil {
		return err
	}
	// example:end-begin-link
	callback, err := provider.roundTrip(start)
	if err != nil {
		return err
	}
	// example:complete-link
	callback.Principal, err = current()
	if err != nil {
		return err
	}
	linked, err := flows.Complete(ctx, provider, callback)
	if err != nil {
		return err
	}
	fmt.Printf("Linked identity: %s/%s\n", linked.Identity.Provider, linked.Identity.ProviderSubject)
	// Linked identity: offline/alice-subject
	// example:end-complete-link
	return nil
}

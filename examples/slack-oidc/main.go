// Package main signs in through Slack OIDC using captured discovery and a local token fixture.
package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/examples/internal/demo"
	"github.com/goforj/auth/oauth"
	"gorm.io/gorm"
)

// main uses disposable storage and never contacts Slack.
func main() { demo.Run(run, demo.Accounts, demo.OAuthStates) }

// run exercises browser-bound state and signed identity verification before account enrollment.
func run(ctx context.Context, db *gorm.DB) error {
	fixture, err := newSlackFixture()
	if err != nil {
		return err
	}
	// This transport is only for this offline demonstration. Production uses the normal HTTPS client.
	httpClient := &http.Client{Transport: fixture}
	// example:slack-oidc
	provider, err := oauth.NewOIDC(ctx, oauth.OIDCConfig{
		Name: "slack", Issuer: "https://slack.com",
		ClientID: "example-slack-id", ClientSecret: "example-slack-secret",
		HTTPClient: httpClient,
	})
	if err != nil {
		return err
	}
	// example:end-slack-oidc
	if err := db.AutoMigrate(&authgorm.OAuthIdentity{}); err != nil {
		return err
	}
	open := func() (*gorm.DB, error) { return db, nil }
	flows, err := authgorm.NewOAuth(open, authgorm.DefaultOAuthAccounts, authgorm.OAuthOptions{
		AppID: "example", AllowSignup: true,
		CallbackURI: func(string) string { return "https://app.example.test/auth/slack/callback" },
	})
	if err != nil {
		return err
	}
	start, err := flows.Begin(ctx, provider, authgorm.OAuthStartInput{})
	if err != nil {
		return err
	}
	// A real handler redirects the browser and saves BrowserBinding in an HttpOnly cookie.
	target, err := url.Parse(start.AuthorizationURL)
	if err != nil {
		return err
	}
	fmt.Println("Authorization host:", target.Hostname())
	// Authorization host: slack.com
	// The fixture signs a token with the nonce from this particular authorization request.
	fixture.nonce = target.Query().Get("nonce")
	result, err := flows.Complete(ctx, provider, authgorm.OAuthCompleteInput{
		State: start.State, Code: "offline-code", BrowserBinding: start.BrowserBinding,
	})
	if err != nil {
		return err
	}
	fmt.Println("Signed in with:", result.Identity.Provider)
	// Signed in with: slack
	fmt.Println("Profile email:", result.Identity.ProviderEmail)
	// Profile email: alice@example.test
	return nil
}

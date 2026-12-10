// Package main builds a sign-in redirect for each built-in OAuth provider.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/url"

	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/examples/internal/demo"
	"github.com/goforj/auth/oauth"
	"gorm.io/gorm"
)

// main prepares redirects offline with example credentials.
func main() { demo.Run(run, demo.OAuthStates) }

// run uses the application's normal OAuth flow to generate state for each redirect.
func run(ctx context.Context, db *gorm.DB) error {
	open := func() (*gorm.DB, error) { return db, nil }
	flows, err := authgorm.NewOAuth(open, authgorm.DefaultOAuthAccounts, authgorm.OAuthOptions{
		AppID:       "example",
		CallbackURI: func(name string) string { return "https://app.example.test/auth/" + name + "/callback" },
	})
	if err != nil {
		return err
	}
	// A deployment loads its Apple signing key from configuration.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	// example:github
	github := oauth.NewGitHub(oauth.GitHubConfig{
		ClientConfig: oauth.ClientConfig{ClientID: "example-github-id"},
		ClientSecret: "example-github-secret",
	})
	// example:end-github
	// example:google
	google := oauth.NewGoogle(oauth.GoogleConfig{
		ClientConfig: oauth.ClientConfig{ClientID: "example-google-id"},
		ClientSecret: "example-google-secret",
	})
	// example:end-google
	// example:microsoft
	microsoft := oauth.NewMicrosoft(oauth.MicrosoftConfig{
		ClientConfig: oauth.ClientConfig{ClientID: "example-microsoft-id"},
		ClientSecret: "example-microsoft-secret", Tenant: "common",
	})
	// example:end-microsoft
	// example:apple
	apple := oauth.NewApple(oauth.AppleConfig{
		ClientConfig: oauth.ClientConfig{ClientID: "example-apple-service"},
		TeamID:       "example-team", KeyID: "example-key", PrivateKey: key,
	})
	// example:end-apple
	// example:gitlab
	gitlab := oauth.NewGitLab(oauth.ProfileConfig{
		ClientConfig: oauth.ClientConfig{ClientID: "example-gitlab-id"},
		ClientSecret: "example-gitlab-secret",
	})
	// example:end-gitlab
	// example:discord
	discord := oauth.NewDiscord(oauth.ProfileConfig{
		ClientConfig: oauth.ClientConfig{ClientID: "example-discord-id"},
		ClientSecret: "example-discord-secret",
	})
	// example:end-discord
	// example:linkedin
	linkedin := oauth.NewLinkedIn(oauth.ProfileConfig{
		ClientConfig: oauth.ClientConfig{ClientID: "example-linkedin-id"},
		ClientSecret: "example-linkedin-secret",
	})
	// example:end-linkedin
	// example:facebook
	facebook := oauth.NewFacebook(oauth.FacebookConfig{
		ClientConfig: oauth.ClientConfig{ClientID: "example-facebook-id"},
		ClientSecret: "example-facebook-secret",
	})
	// example:end-facebook
	for _, provider := range []oauth.Provider{github, google, microsoft, apple, gitlab, discord, linkedin, facebook} {
		start, err := flows.Begin(ctx, provider, authgorm.OAuthStartInput{})
		if err != nil {
			return err
		}
		target, err := url.Parse(start.AuthorizationURL)
		if err != nil {
			return err
		}
		fmt.Println(provider.Name(), target.Hostname())
	}
	// github github.com
	// google accounts.google.com
	// microsoft login.microsoftonline.com
	// apple appleid.apple.com
	// gitlab gitlab.com
	// discord discord.com
	// linkedin www.linkedin.com
	// facebook www.facebook.com
	return nil
}

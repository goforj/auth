package oauth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestProfileProviders exercises each built-in with its production URLs and documented wire format.
func TestProfileProviders(t *testing.T) {
	for _, tc := range []struct {
		name, tokenURL, userURL, profile string
		subject, username, avatar        string
		verified                         bool
		newClient                        func(ProfileConfig) *Client
	}{
		{"gitlab", "https://gitlab.com/oauth/token", "https://gitlab.com/oauth/userinfo",
			`{"sub":"42","preferred_username":"alice","name":"Alice","email":"A@Example.org","email_verified":true}`,
			"42", "alice", "", true, NewGitLab},
		{"discord", "https://discord.com/api/v10/oauth2/token", "https://discord.com/api/v10/users/@me",
			`{"id":"80351110224678912","username":"alice","global_name":"Alice","avatar":"avatarhash","email":"A@Example.org","verified":true}`,
			"80351110224678912", "alice", "https://cdn.discordapp.com/avatars/80351110224678912/avatarhash.png", true, NewDiscord},
		{"linkedin", "https://www.linkedin.com/oauth/v2/accessToken", "https://api.linkedin.com/v2/userinfo",
			`{"sub":"pairwise-id","name":"Alice","email":"A@Example.org","picture":"https://example.org/avatar"}`,
			"pairwise-id", "", "https://example.org/avatar", false, NewLinkedIn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpClient := &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
				var body string
				switch r.URL.String() {
				case tc.tokenURL:
					if r.Method != http.MethodPost || r.PostFormValue("client_secret") != "secret" || r.PostFormValue("code_verifier") != "verifier" || r.PostFormValue("redirect_uri") != "https://app.example/callback" {
						t.Fatal("unexpected token exchange")
					}
					body = `{"access_token":"access","token_type":"Bearer"}`
				case tc.userURL:
					if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer access" {
						t.Fatal("expected authenticated profile lookup")
					}
					body = tc.profile
				default:
					t.Fatalf("unexpected provider endpoint %s", r.URL.Path)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			client := tc.newClient(ProfileConfig{ClientConfig: ClientConfig{ClientID: "client", HTTPClient: httpClient}, ClientSecret: "secret"})
			user, err := client.ResolveIdentity(context.Background(), Callback{Code: "code", RedirectURI: "https://app.example/callback", CodeVerifier: "verifier"})
			if err != nil || user.Provider != tc.name || user.Subject != tc.subject || user.Email != "a@example.org" || user.EmailVerified != tc.verified || user.DisplayName != "Alice" || user.Username != tc.username || user.AvatarURL != tc.avatar {
				t.Fatalf("unexpected %s identity, error %v", tc.name, err)
			}
		})
	}
}

// TestDiscordProfile checks the ID boundary and optional Discord profile fields.
func TestDiscordProfile(t *testing.T) {
	for _, profile := range []string{`{}`, `{"id":"0"}`, `{"id":"0042"}`, `{"id":"bad"}`, `{"id":"18446744073709551616"}`, `not json`} {
		server := profileServer(t, profile)
		client := NewDiscord(ProfileConfig{ClientConfig: ClientConfig{ClientID: "id", TokenURL: server.URL + "/token"}, ClientSecret: "secret", UserInfoURL: server.URL + "/profile"})
		if _, err := client.ResolveIdentity(context.Background(), validCallback()); err == nil {
			t.Fatal("accepted invalid Discord profile")
		}
	}
	server := profileServer(t, `{"id":"42","username":"member","verified":true}`)
	client := NewDiscord(ProfileConfig{ClientConfig: ClientConfig{ClientID: "id", TokenURL: server.URL + "/token"}, ClientSecret: "secret", UserInfoURL: server.URL + "/profile"})
	user, err := client.ResolveIdentity(context.Background(), validCallback())
	if err != nil || user.Subject != "42" || user.DisplayName != "member" || user.EmailVerified || user.AvatarURL != "" {
		t.Fatal("unexpected optional Discord profile fields")
	}
	if _, err := NewDiscord(ProfileConfig{}).ResolveIdentity(context.Background(), validCallback()); !errors.Is(err, ErrDisabled) {
		t.Fatal("missing credentials must disable the client")
	}
}

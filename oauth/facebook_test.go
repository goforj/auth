package oauth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

var _ Provider = (*FacebookClient)(nil)

// TestFacebookProtocol checks Meta's documented server-side code flow and profile shape.
func TestFacebookProtocol(t *testing.T) {
	calls := 0
	client := NewFacebook(FacebookConfig{ClientConfig: ClientConfig{ClientID: "app-id", HTTPClient: &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodGet || r.Body != nil {
			t.Fatal("expected documented GET request")
		}
		query := r.URL.Query()
		body := ""
		switch r.URL.Scheme + "://" + r.URL.Host + r.URL.Path {
		case "https://graph.facebook.com/v27.0/oauth/access_token":
			if query.Get("client_id") != "app-id" || query.Get("client_secret") != "app-secret" || query.Get("code") != "code" || query.Get("redirect_uri") != "https://app.example/callback" || query.Has("code_verifier") || r.Header.Get("Authorization") != "" {
				t.Fatal("unexpected code exchange")
			}
			body = `{"access_token":"access-token","token_type":"bearer"}`
		case "https://graph.facebook.com/v27.0/me":
			proof := hmac.New(sha256.New, []byte("app-secret"))
			_, _ = proof.Write([]byte("access-token"))
			if query.Get("fields") != "id,name,email,picture" || query.Get("appsecret_proof") != hex.EncodeToString(proof.Sum(nil)) || query.Has("access_token") || r.Header.Get("Authorization") != "Bearer access-token" {
				t.Fatal("unexpected authenticated profile request")
			}
			body = `{"id":"123456789012345678901234567890","name":" Alice ","email":" Alice@Example.org ","verified":true,"email_verified":true,"picture":{"data":{"url":"https://example.org/avatar"}}}`
		default:
			t.Fatal("unexpected endpoint")
		}
		return facebookResponse(http.StatusOK, body), nil
	})}}, ClientSecret: "app-secret"})
	authURL, err := client.AuthCodeURL(&State{State: "csrf", CodeVerifier: "ignored", Nonce: "ignored"}, "https://app.example/callback")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(authURL)
	if err != nil || parsed.Scheme+"://"+parsed.Host+parsed.Path != "https://www.facebook.com/v27.0/dialog/oauth" {
		t.Fatal("unexpected authorization endpoint")
	}
	q := parsed.Query()
	if q.Get("client_id") != "app-id" || q.Get("response_type") != "code" || q.Get("state") != "csrf" || q.Get("redirect_uri") != "https://app.example/callback" || q.Get("scope") != "public_profile email" || q.Has("code_challenge") || q.Has("code_challenge_method") || q.Has("nonce") {
		t.Fatal("unexpected authorization parameters")
	}
	user, err := client.ResolveIdentity(nil, Callback{Code: "code", RedirectURI: "https://app.example/callback", CodeVerifier: "ignored"})
	if err != nil || calls != 2 || user.Provider != "facebook" || user.Subject != "123456789012345678901234567890" || user.DisplayName != "Alice" || user.Email != "alice@example.org" || user.EmailVerified || user.Username != "" || user.AvatarURL != "https://example.org/avatar" || user.AccessToken != "access-token" || user.RawProfileJSON != "" {
		t.Fatalf("unexpected Facebook identity, error %v", err)
	}
}

// TestFacebookValidation checks disabled clients, state, callback and endpoint failures.
func TestFacebookValidation(t *testing.T) {
	disabled := NewFacebook(FacebookConfig{})
	if disabled.Enabled() || disabled.Name() != "facebook" {
		t.Fatal("unexpected provider metadata")
	}
	if _, err := disabled.AuthCodeURL(nil, ""); !errors.Is(err, ErrDisabled) {
		t.Fatal("expected disabled authorization")
	}
	if _, err := disabled.ResolveIdentity(nil, Callback{}); !errors.Is(err, ErrDisabled) {
		t.Fatal("expected disabled resolution")
	}
	client := NewFacebook(FacebookConfig{ClientConfig: ClientConfig{ClientID: "app"}, ClientSecret: "secret"})
	for _, state := range []*State{nil, {}, {State: " "}} {
		if _, err := client.AuthCodeURL(state, "https://app.example/callback"); !errors.Is(err, ErrInvalidCallback) {
			t.Fatal("accepted invalid state")
		}
	}
	if _, err := client.AuthCodeURL(&State{State: "state"}, " "); !errors.Is(err, ErrInvalidCallback) {
		t.Fatal("accepted missing redirect")
	}
	for _, cb := range []Callback{{}, {Code: "code"}, {RedirectURI: "https://app.example"}} {
		if _, err := client.ResolveIdentity(nil, cb); !errors.Is(err, ErrInvalidCallback) {
			t.Fatal("accepted invalid callback")
		}
	}
	for _, endpoint := range []string{"%", "/relative", "ftp://example.org", "https://user:secret@example.org"} {
		client.client.authURL = endpoint
		if _, err := client.AuthCodeURL(&State{State: "state"}, "https://app.example"); !errors.Is(err, ErrInvalidConfig) {
			t.Fatal("accepted invalid authorization endpoint")
		}
		client.client.tokenURL = endpoint
		if _, err := client.ResolveIdentity(nil, validCallback()); !errors.Is(err, ErrInvalidConfig) {
			t.Fatal("accepted invalid token endpoint")
		}
	}
	client.client.authURL = "https://example.org/auth?nonce=bad&code_challenge=bad&code_challenge_method=bad&custom=keep"
	got, err := client.AuthCodeURL(&State{State: "state"}, "https://app.example")
	if err != nil || strings.Contains(got, "bad") || !strings.Contains(got, "custom=keep") {
		t.Fatal("authorization overrides retained unsupported parameters")
	}
}

// TestFacebookResponses rejects malformed tokens and IDs without inferring email verification.
func TestFacebookResponses(t *testing.T) {
	for _, tc := range []struct {
		name, token, profile string
		status               int
		wantOK               bool
	}{
		{"optional profile", `{"access_token":"access"}`, `{"id":"42"}`, 200, true},
		{"missing email", `{"access_token":"access"}`, `{"id":"42","verified":true}`, 200, true},
		{"missing token", `{}`, ``, 200, false},
		{"blank token", `{"access_token":" "}`, ``, 200, false},
		{"token type", `{"access_token":"access","token_type":"mac"}`, ``, 200, false},
		{"token error", `{"access_token":"access","error":"secret"}`, ``, 200, false},
		{"graph error", `{"error":{"message":"secret"}}`, ``, 200, false},
		{"invalid token JSON", `not json`, ``, 200, false},
		{"missing ID", `{"access_token":"access"}`, `{}`, 200, false},
		{"zero ID", `{"access_token":"access"}`, `{"id":"0"}`, 200, false},
		{"padded ID", `{"access_token":"access"}`, `{"id":"042"}`, 200, false},
		{"invalid ID", `{"access_token":"access"}`, `{"id":"4x"}`, 200, false},
		{"numeric ID", `{"access_token":"access"}`, `{"id":42}`, 200, false},
		{"profile error", `{"access_token":"access"}`, `{"error":{"message":"secret"}}`, 200, false},
		{"invalid profile JSON", `{"access_token":"access"}`, `not json`, 200, false},
		{"HTTP error", `{"access_token":"access"}`, `secret`, 403, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := NewFacebook(FacebookConfig{ClientConfig: ClientConfig{ClientID: "app", HTTPClient: &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
				if strings.HasSuffix(r.URL.Path, "/access_token") {
					return facebookResponse(200, tc.token), nil
				}
				return facebookResponse(tc.status, tc.profile), nil
			})}}, ClientSecret: "secret"})
			identity, err := client.ResolveIdentity(context.Background(), validCallback())
			if (err == nil) != tc.wantOK || identity.EmailVerified {
				t.Fatalf("unexpected response outcome: %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "secret") {
				t.Fatal("provider response leaked into error")
			}
		})
	}
}

// TestFacebookOverridesAndErrors checks trusted overrides, cancellation and transport redaction.
func TestFacebookOverridesAndErrors(t *testing.T) {
	const marker = "private-facebook-marker"
	cfg := FacebookConfig{ClientConfig: ClientConfig{ClientID: marker, TokenURL: "https://example.org/token?custom=keep", HTTPClient: &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("custom") != "keep" {
			t.Fatal("lost endpoint override query")
		}
		if r.URL.Path == "/token" {
			return facebookResponse(200, `{"access_token":"access"}`), nil
		}
		return nil, errors.New(marker + r.URL.String())
	})}}, ClientSecret: marker, UserInfoURL: "https://example.org/me?custom=keep"}
	client := NewFacebook(cfg)
	if _, err := client.ResolveIdentity(context.Background(), validCallback()); err == nil || strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "appsecret_proof") {
		t.Fatal("profile transport error must be redacted")
	}
	client.userInfoURL = "%"
	if _, err := client.ResolveIdentity(context.Background(), validCallback()); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("invalid profile endpoint accepted")
	}
	client.client.http.Transport = roundTripper(func(r *http.Request) (*http.Response, error) { return nil, errors.New(marker + r.URL.String()) })
	if _, err := client.ResolveIdentity(context.Background(), validCallback()); err == nil || strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "client_secret") {
		t.Fatal("token transport error must be redacted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.ResolveIdentity(ctx, validCallback()); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation must be preserved")
	}
	for _, value := range []any{cfg, &cfg, client, *client} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if strings.Contains(fmt.Sprintf(format, value), marker) {
				t.Fatal("diagnostic leaked credential")
			}
		}
		data, err := json.Marshal(value)
		if err != nil || string(data) != "{}" {
			t.Fatal("diagnostic serialization must be opaque")
		}
	}
}

// facebookResponse keeps protocol fixtures independent of live Meta credentials.
func facebookResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

// TestFacebookTransportSafety checks endpoint validation, response limits and redirect rejection.
func TestFacebookTransportSafety(t *testing.T) {
	client := NewFacebook(FacebookConfig{ClientConfig: ClientConfig{ClientID: "app"}, ClientSecret: "secret"})
	if err := client.request(context.Background(), "https://user:secret@example.org", "", &tokenResponse{}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("credential-bearing endpoint accepted")
	}
	for _, stage := range []string{"token", "profile"} {
		for _, failure := range []string{"redirect", "oversized"} {
			t.Run(stage+"/"+failure, func(t *testing.T) {
				calls := 0
				transport := roundTripper(func(r *http.Request) (*http.Response, error) {
					calls++
					if stage == "profile" && strings.HasSuffix(r.URL.Path, "/access_token") {
						return facebookResponse(200, `{"access_token":"access"}`), nil
					}
					if failure == "redirect" {
						response := facebookResponse(http.StatusFound, "private-error")
						response.Header.Set("Location", "https://attacker.example/collect")
						return response, nil
					}
					return facebookResponse(200, strings.Repeat("x", (1<<20)+1)), nil
				})
				client := NewFacebook(FacebookConfig{ClientConfig: ClientConfig{ClientID: "app", HTTPClient: &http.Client{Transport: transport}}, ClientSecret: "secret"})
				if _, err := client.ResolveIdentity(context.Background(), validCallback()); err == nil || strings.Contains(err.Error(), "private-error") {
					t.Fatal("unsafe response accepted")
				}
				wantCalls := 1
				if stage == "profile" {
					wantCalls = 2
				}
				if calls != wantCalls {
					t.Fatal("followed provider redirect")
				}
			})
		}
	}
}

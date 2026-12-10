package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestBuiltInAuthorizationURLs preserves the generated provider names, scopes and PKCE contract.
func TestBuiltInAuthorizationURLs(t *testing.T) {
	key := applePrivateKey(t)
	for _, tc := range []struct {
		name, scopes, auth string
		p                  *Client
	}{
		{"github", "read:user user:email", "https://github.com/login/oauth/authorize", NewGitHub(GitHubConfig{ClientConfig: ClientConfig{ClientID: "client"}, ClientSecret: "secret"})},
		{"google", "openid profile email", "https://accounts.google.com/o/oauth2/v2/auth", NewGoogle(GoogleConfig{ClientConfig: ClientConfig{ClientID: "client"}, ClientSecret: "secret"})},
		{"microsoft", "openid profile email", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize", NewMicrosoft(MicrosoftConfig{ClientConfig: ClientConfig{ClientID: "client"}, ClientSecret: "secret"})},
		{"apple", "name email", "https://appleid.apple.com/auth/authorize", NewApple(AppleConfig{ClientConfig: ClientConfig{ClientID: "client"}, TeamID: "team", KeyID: "key", PrivateKey: key})},
		{"gitlab", "openid profile email", "https://gitlab.com/oauth/authorize", NewGitLab(ProfileConfig{ClientConfig: ClientConfig{ClientID: "client"}, ClientSecret: "secret"})},
		{"discord", "identify email", "https://discord.com/oauth2/authorize", NewDiscord(ProfileConfig{ClientConfig: ClientConfig{ClientID: "client"}, ClientSecret: "secret"})},
		{"linkedin", "openid profile email", "https://www.linkedin.com/oauth/v2/authorization", NewLinkedIn(ProfileConfig{ClientConfig: ClientConfig{ClientID: "client"}, ClientSecret: "secret"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.p.Name() != tc.name || !tc.p.Enabled() {
				t.Fatal("provider identity or enabled state changed")
			}
			raw, err := tc.p.AuthCodeURL(&State{State: "bound-state", CodeVerifier: "verifier", Nonce: "nonce"}, "https://app.example/callback")
			if err != nil {
				t.Fatal(err)
			}
			parsed, _ := url.Parse(raw)
			q := parsed.Query()
			if strings.Split(raw, "?")[0] != tc.auth || q.Get("scope") != tc.scopes || q.Get("state") != "bound-state" || q.Get("client_id") != "client" || q.Get("redirect_uri") != "https://app.example/callback" || q.Get("response_type") != "code" || q.Get("nonce") != "nonce" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != "iMnq5o6zALKXGivsnlom_0F5_WYda32GHkxlV7mq7hQ" {
				t.Fatalf("authorization parameters: %v", q)
			}
			if tc.name == "apple" && q.Get("response_mode") != "form_post" {
				t.Fatal("apple response mode changed")
			}
		})
	}
	tenant := NewMicrosoft(MicrosoftConfig{ClientConfig: ClientConfig{ClientID: "client"}, ClientSecret: "secret", Tenant: "organizations"})
	if !strings.Contains(tenant.authURL, "/organizations/") {
		t.Fatal("tenant ignored")
	}
}

// TestAuthenticatedProfiles resolves facts only through the code exchange and authenticated profile endpoint.
func TestAuthenticatedProfiles(t *testing.T) {
	for _, name := range []string{"github", "google", "microsoft"} {
		t.Run(name, func(t *testing.T) {
			var forms []url.Values
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/token":
					if r.Method != "POST" || r.Header.Get("Accept") != "application/json" {
						t.Error("invalid token request")
					}
					if err := r.ParseForm(); err != nil {
						t.Error(err)
					}
					forms = append(forms, r.PostForm)
					io.WriteString(w, `{"access_token":"access","refresh_token":"refresh","token_type":"Bearer","id_token":"untrusted.claims.ignored"}`)
				case "/profile":
					if r.Header.Get("Authorization") != "Bearer access" {
						t.Error("missing authenticated profile request")
					}
					if name == "github" {
						io.WriteString(w, `{"id":42,"login":"alice","name":"Alice","avatar_url":"https://example/avatar"}`)
					} else {
						io.WriteString(w, `{"sub":"stable-subject","email":" ALICE@EXAMPLE.COM ","email_verified":true,"name":"Alice","picture":"https://example/avatar","preferred_username":"alice"}`)
					}
				case "/emails":
					io.WriteString(w, `[{"email":"other@example.com","verified":false},{"email":" ALICE@EXAMPLE.COM ","primary":true,"verified":true}]`)
				default:
					t.Error("unexpected request")
				}
			}))
			defer server.Close()
			cfg := ClientConfig{ClientID: "client", TokenURL: server.URL + "/token", HTTPClient: server.Client()}
			var p *Client
			switch name {
			case "github":
				p = NewGitHub(GitHubConfig{ClientConfig: cfg, ClientSecret: "secret", UserInfoURL: server.URL + "/profile", EmailsURL: server.URL + "/emails"})
			case "google":
				p = NewGoogle(GoogleConfig{ClientConfig: cfg, ClientSecret: "secret", UserInfoURL: server.URL + "/profile"})
			case "microsoft":
				p = NewMicrosoft(MicrosoftConfig{ClientConfig: cfg, ClientSecret: "secret", UserInfoURL: server.URL + "/profile"})
			}
			for _, verifier := range []string{"pkce-verifier", ""} {
				got, err := p.ResolveIdentity(context.Background(), Callback{Code: "code", RedirectURI: "https://app.example/callback", CodeVerifier: verifier, State: "legacy-state", Nonce: "bound-nonce"})
				if err != nil {
					t.Fatal(err)
				}
				subject := "stable-subject"
				if name == "github" {
					subject = "42"
				}
				if got.Provider != name || got.Subject != subject || got.Email != "alice@example.com" || !got.EmailVerified || got.DisplayName != "Alice" || got.Username != "alice" || got.AccessToken != "access" || got.RefreshToken != "refresh" {
					t.Fatalf("resolved identity incorrect: provider=%s subject=%s email=%s verified=%v", got.Provider, got.Subject, got.Email, got.EmailVerified)
				}
				form := forms[len(forms)-1]
				expected := url.Values{"client_id": {"client"}, "client_secret": {"secret"}, "code": {"code"}, "grant_type": {"authorization_code"}, "redirect_uri": {"https://app.example/callback"}}
				if verifier != "" {
					expected.Set("code_verifier", verifier)
				}
				if !reflect.DeepEqual(form, expected) {
					t.Fatal("token exchange form does not preserve callback fields")
				}
			}
		})
	}
}

// TestMicrosoftEmailRequiresExplicitVerification prevents legacy inferred verification from authorizing linking.
func TestMicrosoftEmailRequiresExplicitVerification(t *testing.T) {
	for _, profile := range []string{`{"sub":"subject","email":"alice@example.com"}`, `{"sub":"subject","preferred_username":"alice@example.com","email_verified":true}`} {
		server := profileServer(t, profile)
		p := NewMicrosoft(MicrosoftConfig{ClientConfig: ClientConfig{ClientID: "client", TokenURL: server.URL + "/token"}, ClientSecret: "secret", UserInfoURL: server.URL + "/profile"})
		identity, err := p.ResolveIdentity(nil, validCallback())
		if err != nil {
			t.Fatal(err)
		}
		if identity.Email != "alice@example.com" || identity.EmailVerified {
			t.Fatal("email presence inferred verification")
		}
	}
}

// TestGitHubProfileEmailRemainsUnverified preserves the generated profile-only trust policy.
func TestGitHubProfileEmailRemainsUnverified(t *testing.T) {
	server := profileServer(t, `{"id":42,"email":"alice@example.com","login":"alice"}`)
	p := NewGitHub(GitHubConfig{ClientConfig: ClientConfig{ClientID: "client", TokenURL: server.URL + "/token"}, ClientSecret: "secret", UserInfoURL: server.URL + "/profile"})
	got, err := p.ResolveIdentity(context.Background(), validCallback())
	if err != nil || got.EmailVerified || got.DisplayName != "alice" {
		t.Fatalf("profile email trust or fallback: %v", err)
	}
}

// TestCustomProviderBindsIdentity validates the adapter's configured provider and stable subject.
func TestCustomProviderBindsIdentity(t *testing.T) {
	server := profileServer(t, `{}`)
	scopes := []string{"profile"}
	params := map[string]string{"prompt": "login", "client_id": "spoofed", "state": "spoofed", "nonce": "spoofed"}
	expected := Identity{Subject: " subject ", Email: " U@EXAMPLE.COM ", EmailVerified: true}
	resolverErr := error(nil)
	p, err := NewCustom(CustomConfig{ClientConfig: ClientConfig{ClientID: "client", AuthURL: server.URL + "/authorize", TokenURL: server.URL + "/token"}, Name: " Custom ", ClientSecret: "secret", Scopes: scopes, AuthParams: params, ResolveProfile: func(ctx context.Context, access string) (Identity, error) {
		if access != "access" || ctx == nil {
			t.Fatal("resolver missing context or credential")
		}
		return expected, resolverErr
	}})
	if err != nil {
		t.Fatal(err)
	}
	scopes[0] = "changed"
	params["prompt"] = "changed"
	raw, err := p.AuthCodeURL(&State{State: "state", CodeVerifier: "verifier"}, "https://app/callback")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	if q := u.Query(); q.Get("client_id") != "client" || q.Get("state") != "state" || q.Get("nonce") != "" || q.Get("scope") != "profile" || q.Get("prompt") != "login" {
		t.Fatal("caller mutation or reserved authorization override")
	}
	got, err := p.ResolveIdentity(context.Background(), validCallback())
	if err != nil || got.Provider != "custom" || got.Subject != "subject" || got.Email != "u@example.com" {
		t.Fatalf("custom identity: %v", err)
	}
	expected.Provider = "other"
	if _, err := p.ResolveIdentity(nil, validCallback()); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatal("accepted wrong provider")
	}
	expected.Provider = ""
	expected.Subject = " "
	if _, err := p.ResolveIdentity(nil, validCallback()); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatal("accepted missing subject")
	}
	resolverErr = errors.New("resolver failure")
	if _, err := p.ResolveIdentity(nil, validCallback()); !errors.Is(err, resolverErr) {
		t.Fatal("resolver error lost")
	}
	for _, cfg := range []CustomConfig{{}, {Name: "x", ResolveProfile: func(context.Context, string) (Identity, error) { return Identity{}, nil }}, {Name: "x", ClientConfig: ClientConfig{AuthURL: "https://a", TokenURL: "https://t"}}} {
		if _, err := NewCustom(cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Fatal("accepted invalid custom configuration")
		}
	}
}

// TestProviderValidationAndFailures covers malformed callback, profile and transport responses.
func TestProviderValidationAndFailures(t *testing.T) {
	p := NewGoogle(GoogleConfig{})
	if p.Enabled() {
		t.Fatal("empty configuration enabled")
	}
	if _, err := p.AuthCodeURL(nil, ""); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
	if _, err := p.ResolveIdentity(nil, validCallback()); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
	p = NewGoogle(GoogleConfig{ClientConfig: ClientConfig{ClientID: "client"}, ClientSecret: "secret"})
	for _, state := range []*State{nil, {}, {State: "s"}, {State: "s", CodeVerifier: "v"}} {
		if _, err := p.AuthCodeURL(state, ""); !errors.Is(err, ErrInvalidCallback) {
			t.Fatal("accepted invalid authorization input")
		}
	}
	for _, cb := range []Callback{{}, {Code: "code"}, {RedirectURI: "https://app/callback"}} {
		if _, err := p.ResolveIdentity(nil, cb); !errors.Is(err, ErrInvalidCallback) {
			t.Fatal("accepted invalid callback")
		}
	}
	for _, endpoint := range []string{"%", "file:///tmp/key", "/relative"} {
		p.authURL = endpoint
		if _, err := p.AuthCodeURL(&State{State: "s", CodeVerifier: "v"}, "https://app/callback"); !errors.Is(err, ErrInvalidConfig) {
			t.Fatal("accepted invalid authorization endpoint")
		}
	}
	for _, tc := range []struct {
		name, token, profile string
		status               int
		want                 error
	}{
		{"missing-token", `{}`, `{}`, 200, ErrInvalidIdentity},
		{"token-error", `{"error":"secret-provider-detail","access_token":"ignored"}`, `{}`, 200, ErrInvalidIdentity},
		{"unsupported-token", `{"access_token":"access","token_type":"mac"}`, `{}`, 200, ErrInvalidIdentity},
		{"malformed-token", `{`, `{}`, 200, nil},
		{"missing-subject", `{"access_token":"access"}`, `{"email":"alice@example.com"}`, 200, ErrInvalidIdentity},
		{"malformed-profile", `{"access_token":"access"}`, `{`, 200, nil},
		{"error-profile", `{"access_token":"access"}`, `secret-provider-detail`, 500, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					io.WriteString(w, tc.token)
				} else {
					w.WriteHeader(tc.status)
					io.WriteString(w, tc.profile)
				}
			}))
			defer server.Close()
			p := NewGoogle(GoogleConfig{ClientConfig: ClientConfig{ClientID: "client", TokenURL: server.URL + "/token"}, ClientSecret: "secret", UserInfoURL: server.URL + "/profile"})
			if _, err := p.ResolveIdentity(nil, validCallback()); err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || strings.Contains(err.Error(), "secret-provider-detail") {
				t.Fatalf("error lost or exposed provider data: %v", err)
			}
		})
	}
	for _, profile := range []string{`{"id":0}`, `{"id":-1}`} {
		server := profileServer(t, profile)
		p := NewGitHub(GitHubConfig{ClientConfig: ClientConfig{ClientID: "client", TokenURL: server.URL + "/token"}, ClientSecret: "secret", UserInfoURL: server.URL + "/profile"})
		if _, err := p.ResolveIdentity(nil, validCallback()); !errors.Is(err, ErrInvalidIdentity) {
			t.Fatal("accepted invalid github id")
		}
	}
}

// TestHTTPFailureBounds proves deadline propagation, response limits and redirect credential isolation.
func TestHTTPFailureBounds(t *testing.T) {
	for _, mode := range []string{"cancel", "deadline", "timeout", "redirect", "large", "read", "transport", "endpoint"} {
		t.Run(mode, func(t *testing.T) {
			client := &http.Client{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch mode {
				case "deadline", "timeout":
					<-r.Context().Done()
				case "redirect":
					w.Header().Set("Location", "/other")
					w.WriteHeader(302)
				case "large":
					io.WriteString(w, strings.Repeat(" ", 1<<20)+"{}")
				default:
					io.WriteString(w, `{}`)
				}
			}))
			defer server.Close()
			if mode == "timeout" {
				client.Timeout = 5 * time.Millisecond
			}
			if mode == "read" {
				client.Transport = roundTripper(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Body: errorBody{}}, nil
				})
			}
			if mode == "transport" {
				client.Transport = roundTripper(func(*http.Request) (*http.Response, error) { return nil, errors.New("offline") })
			}
			p := newClient("test", ClientConfig{HTTPClient: client}, "secret", "", "", nil)
			if mode == "cancel" || mode == "deadline" {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
				defer cancel()
				if mode == "cancel" {
					cancel()
				}
				err := p.request(ctx, "GET", server.URL, nil, "", &map[string]any{})
				if !errors.Is(err, ctx.Err()) {
					t.Fatalf("context failure lost: %v", err)
				}
				return
			}
			endpoint := server.URL
			if mode == "endpoint" {
				endpoint = "http://%"
			}
			if err := p.request(context.Background(), "GET", endpoint, nil, "", &map[string]any{}); err == nil {
				t.Fatal("expected bounded request failure")
			}
			if client.Timeout == 0 && p.http.Timeout != 15*time.Second {
				t.Fatal("default timeout missing")
			}
		})
	}
	p := newClient("test", ClientConfig{}, "secret", "", "", nil)
	for _, endpoint := range []string{"/relative", "file:///tmp/value", "http://user:secret@example.com"} {
		if err := p.request(context.Background(), "GET", endpoint, nil, "", nil); !errors.Is(err, ErrInvalidConfig) {
			t.Fatal("accepted invalid endpoint")
		}
	}
}

// profileServer supplies a deterministic token exchange and UserInfo response.
func profileServer(t *testing.T, profile string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			io.WriteString(w, `{"access_token":"access"}`)
		} else {
			io.WriteString(w, profile)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

// validCallback supplies the legacy minimum callback accepted by all code exchange clients.
func validCallback() Callback { return Callback{Code: "code", RedirectURI: "https://app/callback"} }

// roundTripper injects deterministic transport failures without an external network dependency.
type roundTripper func(*http.Request) (*http.Response, error)

// RoundTrip implements the standard HTTP transport interface.
func (r roundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return r(req) }

// errorBody simulates a response stream failure after headers are received.
type errorBody struct{}

// Read exposes a deterministic stream failure.
func (errorBody) Read([]byte) (int, error) { return 0, errors.New("read failed") }

// Close satisfies io.ReadCloser for the failed response stream.
func (errorBody) Close() error { return nil }

// TestGitHubProfileFailures preserves errors from either authenticated GitHub endpoint.
func TestGitHubProfileFailures(t *testing.T) {
	for _, mode := range []string{"profile-error", "email-error", "no-primary", "no-emails", "empty-email"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/token":
					io.WriteString(w, `{"access_token":"access"}`)
				case "/profile":
					if mode == "profile-error" {
						w.WriteHeader(503)
					} else {
						io.WriteString(w, `{"id":42}`)
					}
				case "/emails":
					switch mode {
					case "email-error":
						w.WriteHeader(503)
					case "no-primary":
						io.WriteString(w, `[{"email":"first@example.com","verified":true},{"email":"other@example.com"}]`)
					case "empty-email":
						io.WriteString(w, `[{"email":" ","verified":true}]`)
					default:
						io.WriteString(w, `[]`)
					}
				}
			}))
			defer server.Close()
			p := NewGitHub(GitHubConfig{ClientConfig: ClientConfig{ClientID: "client", TokenURL: server.URL + "/token"}, ClientSecret: "secret", UserInfoURL: server.URL + "/profile", EmailsURL: server.URL + "/emails"})
			got, err := p.ResolveIdentity(context.Background(), validCallback())
			if mode == "profile-error" || mode == "email-error" {
				if err == nil {
					t.Fatal("GitHub endpoint error lost")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if mode == "no-primary" {
				if got.Email != "first@example.com" || !got.EmailVerified {
					t.Fatal("fallback email changed")
				}
			} else if got.Email != "" || got.EmailVerified {
				t.Fatal("missing address was verified")
			}
		})
	}
}

// TestBodyReadCancellationPreservesContext checks cancellation after response headers arrive.
func TestBodyReadCancellationPreservesContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := newClient("test", ClientConfig{HTTPClient: &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: cancelBody{cancel}}, nil
	})}}, "secret", "", "", nil)
	if err := p.request(ctx, "GET", "https://provider.example", nil, "", &map[string]any{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("body cancellation error: %v", err)
	}
}

// TestResponseLimitBoundary accepts a complete JSON document at the maximum response size.
func TestResponseLimitBoundary(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"value":"`+strings.Repeat("x", (1<<20)-12)+`"}`)
	}))
	defer server.Close()
	p := newClient("test", ClientConfig{}, "secret", "", "", nil)
	var got map[string]string
	if err := p.request(context.Background(), "GET", server.URL, nil, "", &got); err != nil {
		t.Fatal(err)
	}
	if len(got["value"]) != (1<<20)-12 {
		t.Fatal("boundary response truncated")
	}
}

// TestSensitiveFieldsAreNotSerialized keeps temporary OAuth credentials out of JSON diagnostics.
func TestSensitiveFieldsAreNotSerialized(t *testing.T) {
	for _, value := range []any{State{State: "state", CodeVerifier: "private-verifier", Nonce: "private-nonce"}, Callback{Code: "private-code", CodeVerifier: "private-verifier", Nonce: "private-nonce"}, Identity{AccessToken: "private-access", RefreshToken: "private-refresh", RawProfileJSON: "private-profile"}} {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "private-") {
			t.Fatal("serialized temporary OAuth credentials")
		}
	}
}

// cancelBody deterministically cancels a caller context during the response-body read.
type cancelBody struct{ cancel context.CancelFunc }

// Read marks the precise cancellation checkpoint after headers have been accepted.
func (body cancelBody) Read([]byte) (int, error) { body.cancel(); return 0, context.Canceled }

// Close satisfies the response-body lifetime contract.
func (cancelBody) Close() error { return nil }

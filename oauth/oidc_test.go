package oauth_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth/internal/oidctest"
	"github.com/goforj/auth/oauth"
	"github.com/golang-jwt/jwt/v5"
)

// oidcClient keeps all protocol tests on the issuer's trusted TLS transport.
func oidcClient(t *testing.T, issuer *oidctest.Issuer) *oauth.Client {
	t.Helper()
	client, err := oauth.NewOIDC(context.Background(), oauth.OIDCConfig{Name: "corporate", Issuer: issuer.Server.URL, ClientID: "client", ClientSecret: "secret", HTTPClient: issuer.Server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// oidcCallback supplies the exact protocol nonce sent in the authorization request.
func oidcCallback() oauth.Callback {
	return oauth.Callback{Code: "code", State: "state", RedirectURI: "https://app.example/callback", CodeVerifier: "verifier", Nonce: "nonce"}
}

// TestOIDCAuthorizationAndTokenAuthentication preserves discovery scopes, PKCE, nonce and advertised client authentication.
func TestOIDCAuthorizationAndTokenAuthentication(t *testing.T) {
	for _, mode := range []string{"default", "basic", "post", "both"} {
		t.Run(mode, func(t *testing.T) {
			issuer := oidctest.New(t)
			switch mode {
			case "basic":
				issuer.Metadata["token_endpoint_auth_methods_supported"] = []string{"client_secret_basic"}
			case "post":
				issuer.Metadata["token_endpoint_auth_methods_supported"] = []string{"client_secret_post"}
			case "both":
				issuer.Metadata["token_endpoint_auth_methods_supported"] = []string{"client_secret_post", "client_secret_basic"}
			}
			client := oidcClient(t, issuer)
			location, err := client.AuthCodeURL(&oauth.State{State: "state", CodeVerifier: "verifier", Nonce: "nonce"}, "https://app.example/callback")
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := url.Parse(location)
			if err != nil {
				t.Fatal(err)
			}
			q := parsed.Query()
			digest := sha256.Sum256([]byte("verifier"))
			if parsed.Host != strings.TrimPrefix(issuer.Server.URL, "https://") || q.Get("scope") != "openid profile email" || q.Get("nonce") != "nonce" || q.Get("state") != "state" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(digest[:]) {
				t.Fatal("authorization request lost OIDC bindings")
			}
			identity, err := client.ResolveIdentity(context.Background(), oidcCallback())
			if err != nil {
				t.Fatal(err)
			}
			if identity.Provider != "corporate" || identity.Subject == "" || identity.Subject == "same-subject" || identity.Email != "alice@example.com" || !identity.EmailVerified || identity.Username != "alice" || identity.DisplayName != "Alice" || identity.AvatarURL != "https://images.example/alice.png" {
				t.Fatalf("unexpected OIDC identity: %+v", identity)
			}
			if issuer.TokenForm.Get("code_verifier") != "verifier" || issuer.TokenForm.Get("redirect_uri") != "https://app.example/callback" || issuer.TokenForm.Get("grant_type") != "authorization_code" {
				t.Fatal("token exchange lost callback bindings")
			}
			if mode == "post" {
				if issuer.Authorization != "" || issuer.TokenForm.Get("client_secret") != "secret" || issuer.TokenForm.Get("client_id") != "client" {
					t.Fatal("advertised POST authentication was not used")
				}
			} else if issuer.Authorization != "Basic "+base64.StdEncoding.EncodeToString([]byte("client:secret")) || issuer.TokenForm.Get("client_secret") != "" {
				t.Fatal("default Basic authentication was not used exclusively")
			}
			if issuer.UserInfoCalls.Load() != 0 {
				t.Fatal("identity relied on UserInfo")
			}
		})
	}
}

// TestOIDCRejectsInvalidIdentityTokens exercises signed claims independently of successful code exchange.
func TestOIDCRejectsInvalidIdentityTokens(t *testing.T) {
	for _, mode := range []string{"signature", "issuer", "issuer-slash", "audience", "expired", "missing-expiry", "future-issued", "future-not-before", "missing-issued", "malformed-email-verified", "malformed-azp", "nonce", "missing-nonce", "empty-callback-nonce", "empty-subject", "missing-subject", "wrong-azp", "multiple-audiences-no-azp", "untrusted-additional-audience", "trusted-additional-audience-no-azp", "wrong-at-hash", "empty-token", "malformed-token", "unsigned", "hmac"} {
		t.Run(mode, func(t *testing.T) {
			issuer := oidctest.New(t)
			callback := oidcCallback()
			switch mode {
			case "signature":
				key, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					t.Fatal(err)
				}
				issuer.Key = key
			case "issuer":
				issuer.Claims["iss"] = "https://attacker.example"
			case "issuer-slash":
				issuer.Claims["iss"] = issuer.Server.URL + "/"
			case "audience":
				issuer.Claims["aud"] = "other-client"
			case "expired":
				issuer.Claims["exp"] = time.Now().Add(-time.Hour).Unix()
			case "missing-expiry":
				delete(issuer.Claims, "exp")
			case "future-issued":
				issuer.Claims["iat"] = time.Now().Add(time.Hour).Unix()
			case "missing-issued":
				delete(issuer.Claims, "iat")
			case "malformed-email-verified":
				issuer.Claims["email_verified"] = "true"
			case "malformed-azp":
				issuer.Claims["azp"] = 42
			case "future-not-before":
				issuer.Claims["nbf"] = time.Now().Add(time.Hour).Unix()
			case "nonce":
				issuer.Claims["nonce"] = "other-nonce"
			case "missing-nonce":
				delete(issuer.Claims, "nonce")
			case "empty-callback-nonce":
				callback.Nonce = ""
			case "empty-subject":
				issuer.Claims["sub"] = ""
			case "missing-subject":
				delete(issuer.Claims, "sub")
			case "wrong-azp":
				issuer.Claims["azp"] = "other-client"
			case "untrusted-additional-audience":
				issuer.Claims["aud"] = []string{"client", "another-client"}
				issuer.Claims["azp"] = "client"
			case "trusted-additional-audience-no-azp":
				issuer.Claims["aud"] = []string{"client", "another-client"}
			case "multiple-audiences-no-azp":
				issuer.Claims["aud"] = []string{"client", "other-client"}
			case "wrong-at-hash":
				issuer.Claims["at_hash"] = "invalid"
			case "empty-token":
				issuer.TokenResponse["id_token"] = ""
			case "malformed-token":
				issuer.Token = "not.a.jwt"
			case "unsigned":
				token := jwt.NewWithClaims(jwt.SigningMethodNone, issuer.Claims)
				encoded, err := token.SignedString(jwt.UnsafeAllowNoneSignatureType)
				if err != nil {
					t.Fatal(err)
				}
				issuer.Token = encoded
			case "hmac":
				token := jwt.NewWithClaims(jwt.SigningMethodHS256, issuer.Claims)
				token.Header["kid"] = "test-key"
				encoded, err := token.SignedString([]byte("secret"))
				if err != nil {
					t.Fatal(err)
				}
				issuer.Token = encoded
			}
			client := oidcClient(t, issuer)
			if mode == "trusted-additional-audience-no-azp" {
				var err error
				client, err = oauth.NewOIDC(context.Background(), oauth.OIDCConfig{Name: "corporate", Issuer: issuer.Server.URL, ClientID: "client", ClientSecret: "secret", HTTPClient: issuer.Server.Client(), TrustedAudiences: []string{"another-client"}})
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := client.ResolveIdentity(context.Background(), callback); err == nil {
				t.Fatal("accepted invalid identity token")
			}
		})
	}
}

// TestOIDCValidOptionalClaimsAndOpaqueSubject preserves exact subject bytes and issuer namespace.
func TestOIDCValidOptionalClaimsAndOpaqueSubject(t *testing.T) {
	issuer := oidctest.New(t)
	issuer.Claims["aud"] = []string{"client", "another-client"}
	issuer.Claims["azp"] = "client"
	digest := sha256.Sum256([]byte("oidc-access"))
	issuer.Claims["at_hash"] = base64.RawURLEncoding.EncodeToString(digest[:len(digest)/2])
	client, err := oauth.NewOIDC(context.Background(), oauth.OIDCConfig{Name: "corporate", Issuer: issuer.Server.URL, ClientID: "client", ClientSecret: "secret", HTTPClient: issuer.Server.Client(), TrustedAudiences: []string{"another-client"}})
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(client *oauth.Client) string {
		t.Helper()
		identity, err := client.ResolveIdentity(context.Background(), oidcCallback())
		if err != nil {
			t.Fatal(err)
		}
		return identity.Subject
	}
	first := resolve(client)
	issuer.Claims["aud"] = "client"
	if again := resolve(oidcClient(t, issuer)); again != first {
		t.Fatal("subject changed when reconstructing the same issuer")
	}
	seen := map[string]bool{first: true}
	for _, subject := range []string{" same-subject ", "SAME-SUBJECT", "   "} {
		issuer.Claims["sub"] = subject
		key := resolve(client)
		if seen[key] {
			t.Fatalf("distinct raw subject %q shared an identity key", subject)
		}
		seen[key] = true
	}
	other := oidctest.New(t)
	if resolve(oidcClient(t, other)) == first {
		t.Fatal("same subject from distinct issuers shared an identity key")
	}
}

// TestOIDCRejectsUntrustedDiscovery prevents issuer substitution and insecure endpoints.
func TestOIDCRejectsUntrustedDiscovery(t *testing.T) {
	for _, mode := range []string{"http-issuer", "issuer-mismatch", "issuer-slash", "http-authorization", "http-token", "http-keys", "missing-keys", "unsupported-auth"} {
		t.Run(mode, func(t *testing.T) {
			issuer := oidctest.New(t)
			cfg := oauth.OIDCConfig{Name: "corporate", Issuer: issuer.Server.URL, ClientID: "client", ClientSecret: "secret", HTTPClient: issuer.Server.Client()}
			switch mode {
			case "http-issuer":
				cfg.Issuer = strings.Replace(issuer.Server.URL, "https:", "http:", 1)
			case "issuer-mismatch":
				issuer.Metadata["issuer"] = "https://attacker.example"
			case "issuer-slash":
				issuer.Metadata["issuer"] = issuer.Server.URL + "/"
			case "http-authorization":
				issuer.Metadata["authorization_endpoint"] = "http://issuer.example/authorize"
			case "http-token":
				issuer.Metadata["token_endpoint"] = "http://issuer.example/token"
			case "http-keys":
				issuer.Metadata["jwks_uri"] = "http://issuer.example/keys"
			case "missing-keys":
				delete(issuer.Metadata, "jwks_uri")
			case "unsupported-auth":
				issuer.Metadata["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"}
			}
			if _, err := oauth.NewOIDC(context.Background(), cfg); err == nil {
				t.Fatal("accepted untrusted discovery configuration")
			}
		})
	}
}

// oidcRoundTripper isolates transport faults without requiring external issuer infrastructure.
type oidcRoundTripper func(*http.Request) (*http.Response, error)

// RoundTrip lets tests observe or interrupt one discovery, token, or signing-key request.
func (transport oidcRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

// TestOIDCCancellationPreservesContextErrors covers both startup and request-time cancellation.
func TestOIDCCancellationPreservesContextErrors(t *testing.T) {
	for _, endpoint := range []string{"/.well-known/openid-configuration", "/token", "/keys"} {
		t.Run(endpoint, func(t *testing.T) {
			issuer := oidctest.New(t)
			transport := issuer.Server.Client().Transport
			entered, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			cfg := oauth.OIDCConfig{Name: "corporate", Issuer: issuer.Server.URL, ClientID: "client", ClientSecret: "secret", HTTPClient: &http.Client{Transport: oidcRoundTripper(func(request *http.Request) (*http.Response, error) {
				if request.URL.Path == endpoint {
					close(entered)
					select {
					case <-release:
						return nil, context.Canceled
					case <-request.Context().Done():
						return nil, request.Context().Err()
					}
				}
				return transport.RoundTrip(request)
			})}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan error, 1)
			if endpoint == "/.well-known/openid-configuration" {
				go func() { _, err := oauth.NewOIDC(ctx, cfg); result <- err }()
			} else {
				client, err := oauth.NewOIDC(context.Background(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				go func() { _, err := client.ResolveIdentity(ctx, oidcCallback()); result <- err }()
			}
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("request did not reach cancellation checkpoint")
			}
			cancel()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cancellation lost context error: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("OIDC call ignored cancellation")
			}
		})
	}
}

// TestOIDCSigningKeyCacheRefreshesOnRotation verifies one client survives a normal signing-key change.
func TestOIDCSigningKeyCacheRefreshesOnRotation(t *testing.T) {
	issuer := oidctest.New(t)
	client := oidcClient(t, issuer)
	first, err := client.ResolveIdentity(context.Background(), oidcCallback())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ResolveIdentity(context.Background(), oidcCallback()); err != nil {
		t.Fatal(err)
	}
	if issuer.KeyCalls.Load() != 1 {
		t.Fatal("unchanged signing key was not cached")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuer.Key, issuer.KeysKey, issuer.KeyID = key, key, "rotated-key"
	second, err := client.ResolveIdentity(context.Background(), oidcCallback())
	if err != nil {
		t.Fatal(err)
	}
	if first.Subject != second.Subject || issuer.KeyCalls.Load() != 2 {
		t.Fatal("key rotation changed identity or failed to refresh cached keys")
	}
}

// TestOIDCResponseLimitsBoundEveryEndpoint rejects oversized discovery, exchange, and signing-key responses.
func TestOIDCResponseLimitsBoundEveryEndpoint(t *testing.T) {
	for _, endpoint := range []string{"/.well-known/openid-configuration", "/token", "/keys"} {
		t.Run(endpoint, func(t *testing.T) {
			issuer := oidctest.New(t)
			transport := issuer.Server.Client().Transport
			cfg := oauth.OIDCConfig{Name: "corporate", Issuer: issuer.Server.URL, ClientID: "client", ClientSecret: "secret", HTTPClient: &http.Client{Transport: oidcRoundTripper(func(request *http.Request) (*http.Response, error) {
				if request.URL.Path == endpoint {
					return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(strings.Repeat(" ", (1<<20)+1) + `{}`)), Request: request}, nil
				}
				return transport.RoundTrip(request)
			})}}
			client, err := oauth.NewOIDC(context.Background(), cfg)
			if endpoint == "/.well-known/openid-configuration" {
				if err == nil {
					t.Fatal("oversized discovery response accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.ResolveIdentity(context.Background(), oidcCallback()); err == nil {
				t.Fatal("oversized OIDC response accepted")
			}
		})
	}
}

// TestOIDCConfigurationAndScopes validates constructor branches before network use and copies caller-owned scopes.
func TestOIDCConfigurationAndScopes(t *testing.T) {
	issuer := oidctest.New(t)
	valid := oauth.OIDCConfig{Name: "corporate", Issuer: issuer.Server.URL, ClientID: "client", ClientSecret: "secret", HTTPClient: issuer.Server.Client()}
	for _, mode := range []string{"empty-name", "invalid-name", "reserved-name", "empty-id", "empty-secret", "issuer-query", "issuer-fragment", "issuer-user", "empty-auth-methods", "empty-algorithms", "unsafe-algorithms"} {
		t.Run(mode, func(t *testing.T) {
			cfg := valid
			switch mode {
			case "empty-name":
				cfg.Name = ""
			case "invalid-name":
				cfg.Name = "../corporate"
			case "reserved-name":
				cfg.Name = "google"
			case "empty-id":
				cfg.ClientID = " "
			case "empty-secret":
				cfg.ClientSecret = " "
			case "issuer-query":
				cfg.Issuer += "?tenant=other"
			case "issuer-fragment":
				cfg.Issuer += "#other"
			case "issuer-user":
				cfg.Issuer = strings.Replace(cfg.Issuer, "https://", "https://user@", 1)
			case "empty-auth-methods":
				issuer.Metadata["token_endpoint_auth_methods_supported"] = []string{}
			case "empty-algorithms":
				issuer.Metadata["id_token_signing_alg_values_supported"] = []string{}
			case "unsafe-algorithms":
				issuer.Metadata["id_token_signing_alg_values_supported"] = []string{"none", "HS256"}
			}
			if _, err := oauth.NewOIDC(nil, cfg); !errors.Is(err, oauth.ErrInvalidConfig) {
				t.Fatalf("configuration error: %v", err)
			}
			delete(issuer.Metadata, "token_endpoint_auth_methods_supported")
			issuer.Metadata["id_token_signing_alg_values_supported"] = []string{"RS256"}
		})
	}
	for _, scopes := range [][]string{{"custom"}, {"openid", "custom"}, {}} {
		cfg := valid
		cfg.Scopes = scopes
		client, err := oauth.NewOIDC(nil, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if len(scopes) > 0 {
			scopes[0] = "mutated"
		}
		location, err := client.AuthCodeURL(&oauth.State{State: "state", CodeVerifier: "verifier", Nonce: "nonce"}, "https://app.example/callback")
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := url.Parse(location)
		if err != nil {
			t.Fatal(err)
		}
		scope := parsed.Query().Get("scope")
		if !strings.Contains(scope, "openid") || strings.Contains(scope, "mutated") {
			t.Fatal("custom scopes omitted openid or retained caller-owned slice")
		}
	}
}

// TestOIDCPersistedSubjectEncoding freezes the issuer-scoped storage key independently of local server ports.
func TestOIDCPersistedSubjectEncoding(t *testing.T) {
	issuer := oidctest.New(t)
	const canonicalIssuer = "https://identity.example/tenant"
	issuer.Claims["iss"], issuer.Claims["sub"] = canonicalIssuer, "42"
	issuer.Metadata["issuer"] = canonicalIssuer
	transport := issuer.Server.Client().Transport
	localURL, err := url.Parse(issuer.Server.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := oauth.OIDCConfig{Name: "corporate", Issuer: canonicalIssuer, ClientID: "client", ClientSecret: "secret", HTTPClient: &http.Client{Transport: oidcRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host == "identity.example" {
			copy := request.Clone(request.Context())
			location := *request.URL
			location.Scheme, location.Host, location.Path = localURL.Scheme, localURL.Host, "/.well-known/openid-configuration"
			copy.URL = &location
			return transport.RoundTrip(copy)
		}
		return transport.RoundTrip(request)
	})}}
	client, err := oauth.NewOIDC(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := client.ResolveIdentity(context.Background(), oidcCallback())
	if err != nil {
		t.Fatal(err)
	}
	const expected = "oidc1_d12031310e51834a105b32989744cd6e293a2eeaa6ea1ae4a6be563dd680e6de"
	if identity.Subject != expected {
		t.Fatalf("persisted OIDC identity key changed: got %q, want %q", identity.Subject, expected)
	}
}

// TestOIDCDefaultsAndDiagnostics preserves safe default algorithms and redacts all ordinary config formats.
func TestOIDCDefaultsAndDiagnostics(t *testing.T) {
	issuer := oidctest.New(t)
	delete(issuer.Metadata, "id_token_signing_alg_values_supported")
	client := oidcClient(t, issuer)
	if _, err := client.ResolveIdentity(context.Background(), oidcCallback()); err != nil {
		t.Fatal(err)
	}
	if oauth.StateBinding(client) == "" || oauth.StateBinding(oauth.NewGitHub(oauth.GitHubConfig{})) != "" {
		t.Fatal("OIDC state binding was missing or imposed on existing providers")
	}
	cfg := oauth.OIDCConfig{Name: "corporate", Issuer: issuer.Server.URL, ClientID: "private-client", ClientSecret: "private-secret"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := oauth.NewOIDC(ctx, cfg); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled startup error: %v", err)
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{fmt.Sprint(cfg), fmt.Sprintf("%#v", cfg), string(encoded)} {
		if strings.Contains(text, "private-client") || strings.Contains(text, "private-secret") {
			t.Fatal("configuration diagnostics exposed client credentials")
		}
	}
}

// TestOIDCTransportRedaction keeps errors from a configured transport out of diagnostics.
func TestOIDCTransportRedaction(t *testing.T) {
	const secret = "oidc-private-transport-detail"
	cfg := oauth.OIDCConfig{
		Name: "work", Issuer: "https://issuer.example", ClientID: "id", ClientSecret: secret,
		HTTPClient: &http.Client{Transport: oidcRoundTripper(func(*http.Request) (*http.Response, error) {
			return nil, errors.New(secret)
		})},
	}
	if _, err := oauth.NewOIDC(context.Background(), cfg); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatal("OIDC discovery exposed transport details")
	}
}

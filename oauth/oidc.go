package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// OIDCConfig identifies a confidential OpenID Connect client and its trusted issuer.
// Name selects the App's callback route and must be unique in its provider registry.
// Scopes defaults to openid, profile, and email. A custom list always includes openid.
// TrustedAudiences permits explicitly named additional audiences in a multi-audience ID token.
// The client ID must always appear in the audience, and must be its authorized party when there are several.
type OIDCConfig struct {
	Name, Issuer, ClientID, ClientSecret string
	Scopes, TrustedAudiences             []string
	HTTPClient                           *http.Client
}

// String keeps OIDC client credentials out of ordinary diagnostics.
func (OIDCConfig) String() string { return "oauth.OIDCConfig{redacted}" }

// GoString keeps OIDC client credentials out of Go-syntax diagnostics.
func (OIDCConfig) GoString() string { return "oauth.OIDCConfig{redacted}" }

// MarshalJSON keeps OIDC client credentials out of diagnostic serialization.
func (OIDCConfig) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }

// oidcSettings binds pending flows to a specific confidential client configuration.
type oidcSettings struct {
	binding string
	basic   bool
}

// oidcName permits a single lowercase callback path segment within the stock SQL schema.
var oidcName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

// NewOIDC discovers the configured HTTPS issuer and prepares a shared signing key verifier.
// Construct it once at App startup. The profile comes from a signed ID token.
// Identity.Subject is an opaque, case-sensitive issuer and subject pair encoded for SQL storage.
func NewOIDC(ctx context.Context, cfg OIDCConfig) (*Client, error) {
	if !oidcName.MatchString(cfg.Name) || !oidcHTTPS(cfg.Issuer) || strings.Contains(cfg.Issuer, "?") ||
		strings.TrimSpace(cfg.ClientID) == "" || strings.TrimSpace(cfg.ClientSecret) == "" {
		return nil, ErrInvalidConfig
	}
	switch cfg.Name {
	case "apple", "discord", "facebook", "github", "gitlab", "google", "linkedin", "microsoft":
		return nil, ErrInvalidConfig
	}
	if ctx == nil {
		ctx = context.Background()
	}
	scopes := cfg.Scopes
	if scopes == nil {
		scopes = []string{"openid", "profile", "email"}
	} else if !slices.Contains(scopes, "openid") {
		scopes = append([]string{"openid"}, scopes...)
	}
	p := newClient(cfg.Name, ClientConfig{ClientID: cfg.ClientID, HTTPClient: cfg.HTTPClient}, cfg.ClientSecret, "", "", scopes)
	// Key refreshes can outlive the initiating request. Keep their transport bounded, as for discovery and exchange.
	transport := p.http.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	p.http.Transport = oidcTransport{transport}
	var metadata oidcMetadata
	discovery := strings.TrimSuffix(cfg.Issuer, "/") + "/.well-known/openid-configuration"
	if err := p.request(ctx, http.MethodGet, discovery, nil, "", &metadata); err != nil {
		return nil, err
	}
	if metadata.Issuer != cfg.Issuer || !oidcHTTPS(metadata.Authorization) || !oidcHTTPS(metadata.Token) || !oidcHTTPS(metadata.Keys) {
		return nil, ErrInvalidConfig
	}
	basic := metadata.AuthMethods == nil || slices.Contains(metadata.AuthMethods, "client_secret_basic")
	if !basic && !slices.Contains(metadata.AuthMethods, "client_secret_post") {
		return nil, ErrInvalidConfig
	}
	algorithms := metadata.signingAlgorithms()
	if len(algorithms) == 0 {
		return nil, ErrInvalidConfig
	}
	p.authURL, p.tokenURL = metadata.Authorization, metadata.Token
	p.oidc = &oidcSettings{
		binding: oidcDigest(cfg.Issuer, cfg.ClientID, metadata.Authorization, metadata.Token, metadata.Keys),
		basic:   basic,
	}
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), p.http), metadata.Keys)
	verifier := oidc.NewVerifier(cfg.Issuer, keys, &oidc.Config{ClientID: cfg.ClientID, SupportedSigningAlgs: algorithms})
	p.resolve = oidcProfile{issuer: cfg.Issuer, clientID: cfg.ClientID, audiences: slices.Clone(cfg.TrustedAudiences), verifier: verifier}.resolve
	return p, nil
}

// oidcMetadata contains only discovery fields consumed by this confidential code flow.
type oidcMetadata struct {
	Issuer        string   `json:"issuer"`
	Authorization string   `json:"authorization_endpoint"`
	Token         string   `json:"token_endpoint"`
	Keys          string   `json:"jwks_uri"`
	AuthMethods   []string `json:"token_endpoint_auth_methods_supported"`
	Algorithms    []string `json:"id_token_signing_alg_values_supported"`
}

// signingAlgorithms restricts provider metadata to asymmetric algorithms supported by the verifier.
func (m oidcMetadata) signingAlgorithms() []string {
	if m.Algorithms == nil {
		return []string{"RS256"}
	}
	var allowed []string
	for _, alg := range []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"} {
		if slices.Contains(m.Algorithms, alg) {
			allowed = append(allowed, alg)
		}
	}
	return allowed
}

// oidcProfile verifies identity and profile claims from a single signed response.
type oidcProfile struct {
	issuer, clientID string
	audiences        []string
	verifier         *oidc.IDTokenVerifier
}

// resolve uses the original protocol nonce and exact issuer before mapping any profile fields.
func (p oidcProfile) resolve(ctx context.Context, tokens tokenResponse, callback Callback) (Identity, error) {
	id, err := p.verifier.Verify(ctx, tokens.IDToken)
	if err != nil {
		if ctx.Err() != nil {
			return Identity{}, ctx.Err()
		}
		return Identity{}, ErrInvalidIdentity
	}
	if id.Issuer != p.issuer || id.Subject == "" || id.Nonce != callback.Nonce ||
		id.IssuedAt.Unix() <= 0 || id.IssuedAt.After(time.Now().Add(5*time.Minute)) {
		return Identity{}, ErrInvalidIdentity
	}
	var claims struct {
		Party    *string `json:"azp"`
		Email    string  `json:"email"`
		Verified bool    `json:"email_verified"`
		Username string  `json:"preferred_username"`
		Name     string  `json:"name"`
		Picture  string  `json:"picture"`
	}
	if err := id.Claims(&claims); err != nil || !p.acceptsAudiences(id.Audience, claims.Party) {
		return Identity{}, ErrInvalidIdentity
	}
	if id.AccessTokenHash != "" && id.VerifyAccessToken(tokens.AccessToken) != nil {
		return Identity{}, ErrInvalidIdentity
	}
	return Identity{
		Subject: "oidc1_" + oidcDigest(id.Issuer, id.Subject), Username: claims.Username, DisplayName: first(claims.Name, claims.Username),
		Email: claims.Email, EmailVerified: claims.Verified, AvatarURL: claims.Picture,
	}, nil
}

// acceptsAudiences checks authorized-party and additional-audience trust after the verifier checks the client ID.
func (p oidcProfile) acceptsAudiences(audiences []string, party *string) bool {
	if party != nil && *party != p.clientID || len(audiences) > 1 && party == nil {
		return false
	}
	for _, audience := range audiences {
		if audience != p.clientID && !slices.Contains(p.audiences, audience) {
			return false
		}
	}
	return true
}

// oidcHTTPS accepts only absolute HTTPS endpoints without embedded credentials or fragments.
func oidcHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.Contains(raw, "#")
}

// oidcDigest preserves case and field boundaries even on case-insensitive SQL collations.
func oidcDigest(fields ...string) string {
	h := sha256.New()
	for _, field := range fields {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(field))))
		h.Write([]byte(field))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// oidcTransport bounds remote signing-key responses read by the verifier.
type oidcTransport struct{ http.RoundTripper }

// RoundTrip applies the provider response limit before a downstream decoder reads the body.
func (t oidcTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := t.RoundTripper.RoundTrip(r)
	if err != nil {
		if r.Context().Err() != nil {
			return nil, r.Context().Err()
		}
		return nil, errors.New("OIDC transport failed")
	}
	response.Body = http.MaxBytesReader(nil, response.Body, 1<<20)
	return response, nil
}

// StateBinding identifies the provider configuration that may finish a pending flow.
// Existing providers that do not bind state to configuration return the empty string.
func StateBinding(provider Provider) string {
	if bound, ok := provider.(interface{ StateBinding() string }); ok {
		return bound.StateBinding()
	}
	return ""
}

// StateBinding binds an OIDC authorization to the same issuer, client, and discovery endpoints.
func (p *Client) StateBinding() string {
	if p.oidc != nil {
		return p.oidc.binding
	}
	return ""
}

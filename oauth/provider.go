// Package oauth resolves external identities before application-owned account transactions.
// The application owns callback state consumption, session binding, account eligibility,
// and linking policy. Provider and Subject together form the durable external identity key.
package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrDisabled indicates missing provider credentials.
var ErrDisabled = errors.New("oauth provider disabled")

// ErrInvalidCallback indicates missing authorization code or authorization state input.
var ErrInvalidCallback = errors.New("invalid oauth callback")

// ErrInvalidIdentity indicates that the provider did not establish a stable identity.
var ErrInvalidIdentity = errors.New("invalid oauth identity")

// ErrInvalidConfig indicates invalid provider configuration.
var ErrInvalidConfig = errors.New("invalid oauth configuration")

// State carries application-owned state, PKCE and optional nonce values.
// The application must bind these values to the initiating browser and consume state once.
type State struct {
	State        string
	CodeVerifier string `json:"-"`
	Nonce        string `json:"-"`
}

// Callback preserves the authorization-code callback input, including legacy optional PKCE and nonce.
// OIDC requires a bound nonce and verifier. Apple checks a supplied nonce.
// State validation belongs to the application.
type Callback struct {
	Code         string `json:"-"`
	State        string
	RedirectURI  string
	CodeVerifier string `json:"-"`
	Nonce        string `json:"-"`
}

// Identity is the resolved provider account, independent of the application's account model.
// EmailVerified is true only for an explicit provider assertion. In particular, Microsoft
// email or preferred_username presence is not verification. Existing applications that relied
// on inferred Microsoft verification must verify email themselves before automatic linking.
type Identity struct {
	Provider       string
	Subject        string
	Email          string
	EmailVerified  bool
	Username       string
	DisplayName    string
	AvatarURL      string
	AccessToken    string `json:"-"`
	RefreshToken   string `json:"-"`
	RawProfileJSON string `json:"-"`
}

// Provider starts and completes one externally authenticated authorization-code flow.
type Provider interface {
	Name() string
	Enabled() bool
	AuthCodeURL(*State, string) (string, error)
	ResolveIdentity(context.Context, Callback) (Identity, error)
}

// ClientConfig supplies common transport and endpoint configuration.
// Empty endpoints select provider defaults. HTTPClient is copied, its nonpositive timeout becomes
// 15 seconds, and redirects are rejected so credentials remain on the configured endpoint.
type ClientConfig struct {
	ClientID   string
	AuthURL    string
	TokenURL   string
	HTTPClient *http.Client
}

// Client implements Provider without owning state storage or account persistence.
// Configure it once; it is safe for concurrent use when custom callbacks are safe.
type Client struct {
	name, clientID, secret, authURL, tokenURL string
	scopes                                    []string
	params                                    map[string]string
	http                                      *http.Client
	resolve                                   func(context.Context, tokenResponse, Callback) (Identity, error)
	apple                                     *AppleConfig
	oidc                                      *oidcSettings
}

// Name returns the stable provider identifier used in persisted identity keys.
func (p *Client) Name() string { return p.name }

// Enabled reports whether the provider's required credentials are configured.
func (p *Client) Enabled() bool {
	if strings.TrimSpace(p.clientID) == "" {
		return false
	}
	if p.apple != nil {
		return p.apple.TeamID != "" && p.apple.KeyID != "" && p.apple.PrivateKey != nil
	}
	return strings.TrimSpace(p.secret) != ""
}

// AuthCodeURL adds PKCE S256 and the supplied nonce to a provider authorization request.
func (p *Client) AuthCodeURL(state *State, redirectURI string) (string, error) {
	if !p.Enabled() {
		return "", ErrDisabled
	}
	if state == nil || (p.oidc != nil && strings.TrimSpace(state.Nonce) == "") || strings.TrimSpace(state.State) == "" || strings.TrimSpace(state.CodeVerifier) == "" || strings.TrimSpace(redirectURI) == "" {
		return "", ErrInvalidCallback
	}
	endpoint, err := url.Parse(p.authURL)
	if err != nil || endpoint.Host == "" || (endpoint.Scheme != "https" && endpoint.Scheme != "http") {
		return "", ErrInvalidConfig
	}
	q := endpoint.Query()
	for key, value := range p.params {
		q.Set(key, value)
	}
	q.Set("client_id", p.clientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", strings.Join(p.scopes, " "))
	q.Set("state", state.State)
	digest := sha256.Sum256([]byte(state.CodeVerifier))
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(digest[:]))
	q.Set("code_challenge_method", "S256")
	q.Del("nonce")
	if state.Nonce != "" {
		q.Set("nonce", state.Nonce)
	}
	endpoint.RawQuery = q.Encode()
	return endpoint.String(), nil
}

// ResolveIdentity exchanges a code and authenticates the provider account before persistence.
// Provider error bodies and credentials are never included in returned errors.
func (p *Client) ResolveIdentity(ctx context.Context, callback Callback) (Identity, error) {
	if !p.Enabled() {
		return Identity{}, ErrDisabled
	}
	if strings.TrimSpace(callback.Code) == "" || strings.TrimSpace(callback.RedirectURI) == "" ||
		(p.oidc != nil && (strings.TrimSpace(callback.Nonce) == "" || strings.TrimSpace(callback.CodeVerifier) == "")) {
		return Identity{}, ErrInvalidCallback
	}
	if ctx == nil {
		ctx = context.Background()
	}
	secret := p.secret
	if p.apple != nil {
		var err error
		secret, err = p.appleSecret()
		if err != nil {
			return Identity{}, err
		}
	}
	values := url.Values{"client_id": {p.clientID}, "client_secret": {secret}, "grant_type": {"authorization_code"}, "code": {callback.Code}, "redirect_uri": {callback.RedirectURI}}
	if callback.CodeVerifier != "" {
		values.Set("code_verifier", callback.CodeVerifier)
	}
	var token tokenResponse
	if err := p.request(ctx, http.MethodPost, p.tokenURL, values, "", &token); err != nil {
		return Identity{}, err
	}
	if token.Error != "" || (token.AccessToken == "" && p.apple == nil) {
		return Identity{}, ErrInvalidIdentity
	}
	if token.TokenType != "" && !strings.EqualFold(token.TokenType, "bearer") {
		return Identity{}, ErrInvalidIdentity
	}
	identity, err := p.resolve(ctx, token, callback)
	if err != nil {
		return Identity{}, err
	}
	if identity.Provider != "" && identity.Provider != p.name {
		return Identity{}, ErrInvalidIdentity
	}
	identity.Provider = p.name
	identity.Subject = strings.TrimSpace(identity.Subject)
	if identity.Subject == "" {
		return Identity{}, ErrInvalidIdentity
	}
	identity.Email = strings.ToLower(strings.TrimSpace(identity.Email))
	if identity.Email == "" {
		identity.EmailVerified = false
	}
	identity.AccessToken = token.AccessToken
	identity.RefreshToken = token.RefreshToken
	return identity, nil
}

// tokenResponse retains provider credentials only in memory during resolution.
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	IDToken      string `json:"id_token"`
	Error        string `json:"error"`
}

// newClient copies caller-owned transport configuration to prevent later option mutation.
func newClient(name string, cfg ClientConfig, secret, authURL, tokenURL string, scopes []string) *Client {
	client := http.Client{Timeout: 15 * time.Second}
	if cfg.HTTPClient != nil {
		client = *cfg.HTTPClient
		if client.Timeout <= 0 {
			client.Timeout = 15 * time.Second
		}
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("oauth redirect rejected") }
	return &Client{name: name, clientID: cfg.ClientID, secret: secret, authURL: first(cfg.AuthURL, authURL), tokenURL: first(cfg.TokenURL, tokenURL), scopes: append([]string(nil), scopes...), params: map[string]string{}, http: &client}
}

// request bounds response bodies and avoids including provider response data in errors.
func (p *Client) request(ctx context.Context, method, endpoint string, form url.Values, token string, target any) error {
	var body io.Reader
	basic := p.oidc != nil && p.oidc.basic && method == http.MethodPost && endpoint == p.tokenURL && form != nil
	if basic {
		form.Del("client_id")
		form.Del("client_secret")
	}
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return ErrInvalidConfig
	}
	if req.URL.Host == "" || req.URL.User != nil || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
		return ErrInvalidConfig
	}
	if basic {
		req.SetBasicAuth(url.QueryEscape(p.clientID), url.QueryEscape(p.secret))
	}
	req.Header.Set("Accept", "application/json")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := p.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// url.Error can include configured URL query parameters. Preserve only the cause.
		if cause := errors.Unwrap(err); cause != nil {
			err = cause
		}
		return fmt.Errorf("oauth transport: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("oauth endpoint returned HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("oauth response read failed")
	}
	if len(data) > 1<<20 {
		return errors.New("oauth response exceeds limit")
	}
	if err := json.Unmarshal(data, target); err != nil {
		return errors.New("invalid oauth response")
	}
	return nil
}

// first selects the first nonempty display value or configured endpoint.
func first(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

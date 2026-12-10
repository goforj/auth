package oauth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// FacebookConfig configures Facebook Login's server-side authorization-code flow.
// Defaults use Graph API v27.0. Endpoint overrides must remain with the same trusted
// Meta app because Facebook subjects are app-scoped, not global account identifiers.
type FacebookConfig struct {
	ClientConfig
	ClientSecret string
	UserInfoURL  string
}

// FacebookClient implements Provider for Facebook Login's confidential web flow.
// The application owns browser-bound, single-use state validation. This flow does
// not advertise PKCE or nonce validation and does not implement Limited Login.
type FacebookClient struct {
	client      *Client
	userInfoURL string
}

// NewFacebook resolves Facebook's app-scoped user ID through an authenticated /me request.
// Email presence and Facebook account verification never imply email verification.
func NewFacebook(cfg FacebookConfig) *FacebookClient {
	return &FacebookClient{
		client: newClient("facebook", cfg.ClientConfig, cfg.ClientSecret,
			"https://www.facebook.com/v27.0/dialog/oauth",
			"https://graph.facebook.com/v27.0/oauth/access_token", []string{"public_profile", "email"}),
		userInfoURL: first(cfg.UserInfoURL, "https://graph.facebook.com/v27.0/me"),
	}
}

// Name returns the provider identifier used with the app-scoped subject.
func (p *FacebookClient) Name() string { return p.client.Name() }

// Enabled reports whether the Meta app ID and secret are configured.
func (p *FacebookClient) Enabled() bool { return p.client.Enabled() }

// AuthCodeURL starts Facebook's code flow with application-owned CSRF state.
// CodeVerifier and Nonce are ignored because this flow does not validate either.
func (p *FacebookClient) AuthCodeURL(state *State, redirectURI string) (string, error) {
	if !p.Enabled() {
		return "", ErrDisabled
	}
	if state == nil || strings.TrimSpace(state.State) == "" || strings.TrimSpace(redirectURI) == "" {
		return "", ErrInvalidCallback
	}
	endpoint, err := url.Parse(p.client.authURL)
	if err != nil || endpoint.Host == "" || endpoint.User != nil || (endpoint.Scheme != "https" && endpoint.Scheme != "http") {
		return "", ErrInvalidConfig
	}
	query := endpoint.Query()
	query.Set("client_id", p.client.clientID)
	query.Set("response_type", "code")
	query.Set("redirect_uri", redirectURI)
	query.Set("scope", strings.Join(p.client.scopes, " "))
	query.Set("state", state.State)
	query.Del("code_challenge")
	query.Del("code_challenge_method")
	query.Del("nonce")
	endpoint.RawQuery = query.Encode()
	return endpoint.String(), nil
}

// ResolveIdentity exchanges the code with the app secret before resolving the app-scoped ID.
// Meta documents a GET exchange; credentials are kept out of returned diagnostics.
func (p *FacebookClient) ResolveIdentity(ctx context.Context, callback Callback) (Identity, error) {
	if !p.Enabled() {
		return Identity{}, ErrDisabled
	}
	if strings.TrimSpace(callback.Code) == "" || strings.TrimSpace(callback.RedirectURI) == "" {
		return Identity{}, ErrInvalidCallback
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tokenURL, err := facebookURL(p.client.tokenURL, url.Values{
		"client_id": {p.client.clientID}, "client_secret": {p.client.secret},
		"code": {callback.Code}, "redirect_uri": {callback.RedirectURI},
	})
	if err != nil {
		return Identity{}, err
	}
	var token tokenResponse
	if err := p.request(ctx, tokenURL, "", &token); err != nil {
		return Identity{}, err
	}
	if token.Error != "" || strings.TrimSpace(token.AccessToken) == "" || (token.TokenType != "" && !strings.EqualFold(token.TokenType, "bearer")) {
		return Identity{}, ErrInvalidIdentity
	}
	proof := hmac.New(sha256.New, []byte(p.client.secret))
	_, _ = proof.Write([]byte(token.AccessToken))
	profileURL, err := facebookURL(p.userInfoURL, url.Values{
		"fields":          {"id,name,email,picture"},
		"appsecret_proof": {hex.EncodeToString(proof.Sum(nil))},
	})
	if err != nil {
		return Identity{}, err
	}
	var user struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Email   string `json:"email"`
		Picture struct {
			Data struct {
				URL string `json:"url"`
			} `json:"data"`
		} `json:"picture"`
	}
	if err := p.request(ctx, profileURL, token.AccessToken, &user); err != nil {
		return Identity{}, err
	}
	if user.ID == "" || user.ID[0] < '1' || user.ID[0] > '9' {
		return Identity{}, ErrInvalidIdentity
	}
	for _, digit := range user.ID {
		if digit < '0' || digit > '9' {
			return Identity{}, ErrInvalidIdentity
		}
	}
	return Identity{Provider: p.Name(), Subject: user.ID, DisplayName: strings.TrimSpace(user.Name),
		Email: strings.ToLower(strings.TrimSpace(user.Email)), AvatarURL: strings.TrimSpace(user.Picture.Data.URL),
		AccessToken: token.AccessToken}, nil
}

// request redacts transport errors because Meta's code exchange places secrets in the URL.
func (p *FacebookClient) request(ctx context.Context, endpoint, token string, target any) error {
	if err := p.client.request(ctx, http.MethodGet, endpoint, nil, token, target); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, ErrInvalidConfig) {
			return ErrInvalidConfig
		}
		return errors.New("facebook oauth request failed")
	}
	return nil
}

// facebookURL validates endpoint overrides before attaching credential-bearing parameters.
func facebookURL(endpoint string, values url.Values) (string, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" || parsed.User != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return "", ErrInvalidConfig
	}
	query := parsed.Query()
	for key, value := range values {
		query[key] = value
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

// String keeps Meta app credentials out of ordinary diagnostics.
func (FacebookConfig) String() string { return "oauth.FacebookConfig{redacted}" }

// GoString keeps Meta app credentials out of Go-syntax diagnostics.
func (FacebookConfig) GoString() string { return "oauth.FacebookConfig{redacted}" }

// MarshalJSON keeps Meta app credentials out of diagnostic serialization.
func (FacebookConfig) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// String keeps Facebook clients opaque in ordinary diagnostics.
func (FacebookClient) String() string { return "oauth.FacebookClient{redacted}" }

// GoString keeps Facebook clients opaque in Go-syntax diagnostics.
func (FacebookClient) GoString() string { return "oauth.FacebookClient{redacted}" }

// MarshalJSON keeps endpoint and transport credentials out of diagnostic serialization.
func (FacebookClient) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

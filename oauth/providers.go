package oauth

import (
	"context"
	"strconv"
	"strings"
)

// GitHubConfig configures GitHub OAuth and its authenticated profile and email endpoints.
type GitHubConfig struct {
	ClientConfig
	ClientSecret string
	UserInfoURL  string
	EmailsURL    string
}

// NewGitHub preserves GitHub's numeric account ID and read:user/user:email scopes.
func NewGitHub(cfg GitHubConfig) *Client {
	p := newClient("github", cfg.ClientConfig, cfg.ClientSecret, "https://github.com/login/oauth/authorize", "https://github.com/login/oauth/access_token", []string{"read:user", "user:email"})
	userURL := first(cfg.UserInfoURL, "https://api.github.com/user")
	emailsURL := first(cfg.EmailsURL, "https://api.github.com/user/emails")
	p.resolve = func(ctx context.Context, token tokenResponse, _ Callback) (Identity, error) {
		var user struct {
			ID        int64  `json:"id"`
			Login     string `json:"login"`
			Name      string `json:"name"`
			Email     string `json:"email"`
			AvatarURL string `json:"avatar_url"`
		}
		if err := p.request(ctx, "GET", userURL, nil, token.AccessToken, &user); err != nil {
			return Identity{}, err
		}
		if user.ID <= 0 {
			return Identity{}, ErrInvalidIdentity
		}
		identity := Identity{Subject: strconv.FormatInt(user.ID, 10), Email: user.Email, Username: strings.TrimSpace(user.Login), DisplayName: first(user.Name, user.Login), AvatarURL: strings.TrimSpace(user.AvatarURL)}
		if strings.TrimSpace(identity.Email) == "" {
			var emails []struct {
				Email    string `json:"email"`
				Primary  bool   `json:"primary"`
				Verified bool   `json:"verified"`
			}
			if err := p.request(ctx, "GET", emailsURL, nil, token.AccessToken, &emails); err != nil {
				return Identity{}, err
			}
			for _, email := range emails {
				if identity.Email == "" || email.Primary {
					identity.Email = strings.TrimSpace(email.Email)
					identity.EmailVerified = email.Verified
				}
				if email.Primary {
					break
				}
			}
		}
		return identity, nil
	}
	return p
}

// GoogleConfig configures Google's code exchange and authenticated OpenID UserInfo endpoint.
type GoogleConfig struct {
	ClientConfig
	ClientSecret string
	UserInfoURL  string
}

// NewGoogle resolves subject and verified email from Google's authenticated UserInfo response.
// An id_token supplied by the token endpoint is never decoded or trusted for identity.
func NewGoogle(cfg GoogleConfig) *Client {
	p := newClient("google", cfg.ClientConfig, cfg.ClientSecret, "https://accounts.google.com/o/oauth2/v2/auth", "https://oauth2.googleapis.com/token", []string{"openid", "profile", "email"})
	p.resolve = userInfoResolver(p, first(cfg.UserInfoURL, "https://openidconnect.googleapis.com/v1/userinfo"), false)
	return p
}

// MicrosoftConfig configures a Microsoft tenant and authenticated OpenID UserInfo endpoint.
// Tenant defaults to common. Endpoint overrides remain available for sovereign clouds and tests.
type MicrosoftConfig struct {
	ClientConfig
	ClientSecret string
	Tenant       string
	UserInfoURL  string
}

// NewMicrosoft preserves the UserInfo sub as the account key across email and username changes.
// Unlike the legacy generated adapter, a nonempty email does not imply EmailVerified.
// Consumers must verify unverified addresses before using them for account linking.
func NewMicrosoft(cfg MicrosoftConfig) *Client {
	tenant := first(cfg.Tenant, "common")
	base := "https://login.microsoftonline.com/" + tenant + "/oauth2/v2.0"
	p := newClient("microsoft", cfg.ClientConfig, cfg.ClientSecret, base+"/authorize", base+"/token", []string{"openid", "profile", "email"})
	p.resolve = userInfoResolver(p, first(cfg.UserInfoURL, "https://graph.microsoft.com/oidc/userinfo"), true)
	return p
}

// userInfoResolver uses only a token-authenticated response as the source of profile facts.
func userInfoResolver(p *Client, endpoint string, microsoft bool) func(context.Context, tokenResponse, Callback) (Identity, error) {
	return func(ctx context.Context, token tokenResponse, _ Callback) (Identity, error) {
		var user struct {
			Subject  string `json:"sub"`
			Email    string `json:"email"`
			Verified bool   `json:"email_verified"`
			Name     string `json:"name"`
			Picture  string `json:"picture"`
			Username string `json:"preferred_username"`
		}
		if err := p.request(ctx, "GET", endpoint, nil, token.AccessToken, &user); err != nil {
			return Identity{}, err
		}
		email := strings.TrimSpace(user.Email)
		verified := user.Verified
		if microsoft && email == "" {
			email = strings.TrimSpace(user.Username)
			verified = false
		}
		return Identity{Subject: user.Subject, Email: email, EmailVerified: verified, Username: strings.TrimSpace(user.Username), DisplayName: first(user.Name, user.Username), AvatarURL: strings.TrimSpace(user.Picture)}, nil
	}
}

// ProfileResolver authenticates and resolves a custom provider's account using its access token.
// The adapter must call the trusted provider, not decode unverified ID token claims. It must
// respect the supplied context. The returned Provider, if present, must match CustomConfig.Name.
type ProfileResolver func(context.Context, string) (Identity, error)

// CustomConfig defines an explicitly configured provider and authenticated profile resolver.
// AuthParams cannot override state, PKCE, client ID, redirect URI, scope or response type.
type CustomConfig struct {
	ClientConfig
	Name           string
	ClientSecret   string
	Scopes         []string
	AuthParams     map[string]string
	ResolveProfile ProfileResolver
}

// NewCustom creates a provider around an application-supplied authenticated profile resolver.
func NewCustom(cfg CustomConfig) (*Client, error) {
	name := strings.ToLower(strings.TrimSpace(cfg.Name))
	if name == "" || cfg.ResolveProfile == nil || cfg.AuthURL == "" || cfg.TokenURL == "" {
		return nil, ErrInvalidConfig
	}
	p := newClient(name, cfg.ClientConfig, cfg.ClientSecret, "", "", cfg.Scopes)
	for key, value := range cfg.AuthParams {
		p.params[key] = value
	}
	resolve := cfg.ResolveProfile
	p.resolve = func(ctx context.Context, token tokenResponse, _ Callback) (Identity, error) {
		return resolve(ctx, token.AccessToken)
	}
	return p, nil
}

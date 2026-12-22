package authapp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/goforj/auth/oauth"
	"goforj.dev/env/v3"
	"goforj.dev/str/v3"
)

// ErrProviderDisabled indicates that the requested OAuth provider is not configured.
var ErrProviderDisabled = errors.New("oauth provider disabled")

// OAuthCompletionResult is the outcome of an OAuth callback.
type OAuthCompletionResult struct {
	User       *User
	Identity   *AuthIdentity
	Tokens     SessionTokens
	RedirectTo string
	Linked     bool
}

// OAuthProvider starts and completes one provider-specific OAuth flow.
type OAuthProvider interface {
	Name() string
	Enabled() bool
	AuthCodeURL(state *OAuthStateToken, redirectURI string) (string, error)
	ResolveIdentity(context.Context, OAuthCallback) (ProviderIdentity, error)
}

// OAuthProviders indexes the configured OAuth providers by name.
type OAuthProviders struct {
	providers map[string]OAuthProvider
}

// NewOAuthProviders creates the built-in OAuth provider registry.
func NewOAuthProviders() *OAuthProviders {
	providers := map[string]OAuthProvider{}
	for _, provider := range []OAuthProvider{
		NewGitHubProvider(),
		NewGoogleProvider(),
		NewMicrosoftProvider(),
		NewAppleProvider(),
	} {
		providers[provider.Name()] = provider
	}
	return &OAuthProviders{providers: providers}
}

// With returns an independent registry with this provider added or replaced.
func (p *OAuthProviders) With(provider OAuthProvider) *OAuthProviders {
	providers := make(map[string]OAuthProvider, len(p.providers)+1)
	for name, value := range p.providers {
		providers[name] = value
	}
	providers[strings.ToLower(strings.TrimSpace(provider.Name()))] = provider
	return &OAuthProviders{providers: providers}
}

// ByName resolves one provider by its stable provider name.
func (p *OAuthProviders) ByName(name string) (OAuthProvider, bool) {
	provider, ok := p.providers[str.Of(name).ToLower().TrimSpace().String()]
	return provider, ok
}

// Names returns the stable provider names in the registry.
func (p *OAuthProviders) Names() []string {
	names := make([]string, 0, len(p.providers))
	for name := range p.providers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// oauthCodeChallenge keeps custom provider integrations compatible.
func oauthCodeChallenge(codeVerifier string) string {
	sum := sha256.Sum256([]byte(codeVerifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// oauthStateTTL applies the existing Project policy.
func oauthStateTTL() time.Duration {
	return parseDurationEnv("AUTH_OAUTH_STATE_TTL", 10*time.Minute)
}

// oauthDefaultRedirectTo keeps sign-in on the account page.
func oauthDefaultRedirectTo() string {
	return "/api/v1/auth/me"
}

// sanitizeOAuthRedirectTarget confines callback navigation to the Project.
func sanitizeOAuthRedirectTarget(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return oauthDefaultRedirectTo()
	}
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return oauthDefaultRedirectTo()
	}
	return value
}

// providerClient adapts the library to the generated provider interface.
type providerClient struct{ *oauth.Client }

// AuthCodeURL forwards only the provider-facing portion of the state.
func (p providerClient) AuthCodeURL(s *OAuthStateToken, uri string) (string, error) {
	return p.Client.AuthCodeURL(&oauth.State{State: s.State, Nonce: s.Nonce, CodeVerifier: s.CodeVerifier}, uri)
}

// ResolveIdentity preserves the generated callback interface.
func (p providerClient) ResolveIdentity(ctx context.Context, c OAuthCallback) (ProviderIdentity, error) {
	i, err := p.Client.ResolveIdentity(ctx, oauth.Callback(c))
	return ProviderIdentity(i), err
}

// providerConfig preserves endpoint overrides for the built-in providers.
func providerConfig(prefix string) oauth.ClientConfig {
	return oauth.ClientConfig{
		ClientID: env.Get(prefix+"CLIENT_ID", ""),
		AuthURL:  env.Get(prefix+"AUTH_URL", ""),
		TokenURL: env.Get(prefix+"TOKEN_URL", ""),
	}
}

// AppleProvider preserves the generated Apple type.
type AppleProvider struct{ providerClient }

// NewAppleProvider reads the Project's existing Apple configuration.
func NewAppleProvider() *AppleProvider {
	const prefix = "AUTH_OAUTH_APPLE_"
	key, _ := oauth.ParseApplePrivateKey([]byte(env.Get(prefix+"PRIVATE_KEY", "")))
	client := oauth.NewApple(oauth.AppleConfig{
		ClientConfig: providerConfig(prefix),
		PrivateKey:   key, TeamID: env.Get(prefix+"TEAM_ID", ""),
		KeyID:        env.Get(prefix+"KEY_ID", ""),
		JWKSURL:      env.Get(prefix+"JWKS_URL", ""),
		ResponseMode: env.Get(prefix+"RESPONSE_MODE", "form_post"),
	})
	return &AppleProvider{providerClient{client}}
}

// GitHubProvider preserves the generated GitHub type.
type GitHubProvider struct{ providerClient }

// NewGitHubProvider reads the Project's existing GitHub configuration.
func NewGitHubProvider() *GitHubProvider {
	const prefix = "AUTH_OAUTH_GITHUB_"
	client := oauth.NewGitHub(oauth.GitHubConfig{
		ClientConfig: providerConfig(prefix),
		ClientSecret: env.Get(prefix+"CLIENT_SECRET", ""),
		UserInfoURL:  env.Get(prefix+"USERINFO_URL", ""),
		EmailsURL:    env.Get(prefix+"EMAILS_URL", ""),
	})
	return &GitHubProvider{providerClient{client}}
}

// GoogleProvider preserves the generated Google type.
type GoogleProvider struct{ providerClient }

// NewGoogleProvider reads the Project's existing Google configuration.
func NewGoogleProvider() *GoogleProvider {
	const prefix = "AUTH_OAUTH_GOOGLE_"
	client := oauth.NewGoogle(oauth.GoogleConfig{
		ClientConfig: providerConfig(prefix),
		ClientSecret: env.Get(prefix+"CLIENT_SECRET", ""),
		UserInfoURL:  env.Get(prefix+"USERINFO_URL", ""),
	})
	return &GoogleProvider{providerClient{client}}
}

// MicrosoftProvider preserves the generated Microsoft type.
type MicrosoftProvider struct{ providerClient }

// NewMicrosoftProvider reads the Project's existing Microsoft configuration.
func NewMicrosoftProvider() *MicrosoftProvider {
	const prefix = "AUTH_OAUTH_MICROSOFT_"
	client := oauth.NewMicrosoft(oauth.MicrosoftConfig{
		ClientConfig: providerConfig(prefix),
		ClientSecret: env.Get(prefix+"CLIENT_SECRET", ""),
		UserInfoURL:  env.Get(prefix+"USERINFO_URL", ""),
		Tenant:       env.Get(prefix+"TENANT", "common"),
	})
	return &MicrosoftProvider{providerClient{client}}
}

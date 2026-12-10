package oauth

import (
	"context"
	"net/url"
	"strconv"
	"strings"
)

// ProfileConfig configures code exchange and the token-authenticated profile endpoint.
// Endpoint overrides must belong to the same trusted issuer for the lifetime of the account links.
type ProfileConfig struct {
	ClientConfig
	ClientSecret string
	UserInfoURL  string
}

// NewGitLab signs in GitLab.com users by their stable OpenID subject.
// A separate GitLab installation needs its own provider name if it shares the identity store.
func NewGitLab(cfg ProfileConfig) *Client {
	p := newClient("gitlab", cfg.ClientConfig, cfg.ClientSecret, "https://gitlab.com/oauth/authorize", "https://gitlab.com/oauth/token", []string{"openid", "profile", "email"})
	p.resolve = userInfoResolver(p, first(cfg.UserInfoURL, "https://gitlab.com/oauth/userinfo"), false)
	return p
}

// NewLinkedIn signs in members using the Sign In with LinkedIn using OpenID Connect product.
func NewLinkedIn(cfg ProfileConfig) *Client {
	p := newClient("linkedin", cfg.ClientConfig, cfg.ClientSecret, "https://www.linkedin.com/oauth/v2/authorization", "https://www.linkedin.com/oauth/v2/accessToken", []string{"openid", "profile", "email"})
	p.resolve = userInfoResolver(p, first(cfg.UserInfoURL, "https://api.linkedin.com/v2/userinfo"), false)
	return p
}

// NewDiscord resolves the account's snowflake ID with Discord's identify and email scopes.
func NewDiscord(cfg ProfileConfig) *Client {
	p := newClient("discord", cfg.ClientConfig, cfg.ClientSecret, "https://discord.com/oauth2/authorize", "https://discord.com/api/v10/oauth2/token", []string{"identify", "email"})
	endpoint := first(cfg.UserInfoURL, "https://discord.com/api/v10/users/@me")
	p.resolve = func(ctx context.Context, token tokenResponse, _ Callback) (Identity, error) {
		var user struct {
			ID         string `json:"id"`
			Username   string `json:"username"`
			GlobalName string `json:"global_name"`
			Email      string `json:"email"`
			Verified   bool   `json:"verified"`
			Avatar     string `json:"avatar"`
		}
		if err := p.request(ctx, "GET", endpoint, nil, token.AccessToken, &user); err != nil {
			return Identity{}, err
		}
		id, err := strconv.ParseUint(user.ID, 10, 64)
		if err != nil || id == 0 || strconv.FormatUint(id, 10) != user.ID {
			return Identity{}, ErrInvalidIdentity
		}
		identity := Identity{
			Subject: user.ID, Username: strings.TrimSpace(user.Username),
			DisplayName: first(user.GlobalName, user.Username), Email: user.Email, EmailVerified: user.Verified,
		}
		if user.Avatar != "" {
			identity.AvatarURL = "https://cdn.discordapp.com/avatars/" + user.ID + "/" + url.PathEscape(user.Avatar) + ".png"
		}
		return identity, nil
	}
	return p
}

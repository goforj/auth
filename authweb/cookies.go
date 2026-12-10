package authweb

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/goforj/auth/session"
)

// Cookies configures the host, path, and names shared by an App's browser endpoints.
// The zero value uses secure, HTTP-only, SameSite=Lax cookies named auth_access
// and auth_refresh, scoped to the current host and the root path.
// Operations panic for invalid configured names; Validate can reject configuration at startup.
type Cookies struct {
	Domain      string
	Path        string
	AccessName  string
	RefreshName string
	AllowHTTP   bool
}

// Validate checks the effective access and refresh wire names before serving requests.
// Empty names select the defaults; other names must be distinct HTTP cookie tokens.
func (c Cookies) Validate() error {
	access, refresh := c.wireNames()
	if err := (&http.Cookie{Name: access}).Valid(); err != nil {
		return fmt.Errorf("authweb: invalid access cookie name: %w", err)
	}
	if err := (&http.Cookie{Name: refresh}).Valid(); err != nil {
		return fmt.Errorf("authweb: invalid refresh cookie name: %w", err)
	}
	if access == refresh {
		return fmt.Errorf("authweb: access and refresh cookie names must differ")
	}
	return nil
}

// SessionTokens carries the cookie values produced by a successful session transition.
// An empty RefreshToken preserves the browser's current refresh credential.
type SessionTokens = session.TokenPair

// Write sends the issued access cookie and any committed refresh successor.
// A protected recovery using the previous credential must leave RefreshToken empty.
func (c Cookies) Write(w http.ResponseWriter, tokens SessionTokens) {
	access, refresh := c.names()
	http.SetCookie(w, c.Cookie(access, tokens.AccessToken, tokens.AccessExpiresAt))
	if strings.TrimSpace(tokens.RefreshToken) != "" {
		http.SetCookie(w, c.Cookie(refresh, tokens.RefreshToken, tokens.RefreshExpiresAt))
	}
}

// Clear expires both canonical cookies with the same scope used for issuance.
func (c Cookies) Clear(w http.ResponseWriter) {
	access, refresh := c.names()
	expired := time.Unix(0, 0).UTC()
	http.SetCookie(w, c.Cookie(access, "", expired))
	http.SetCookie(w, c.Cookie(refresh, "", expired))
}

// Cookie creates an HTTP-only cookie using this App's policy. An OAuth provider
// with a cross-site form callback can select SameSite=None on its own secure
// flow cookie before writing it.
func (c Cookies) Cookie(name, value string, expires time.Time) *http.Cookie {
	if err := c.Validate(); err != nil {
		panic(err)
	}
	now := time.Now().UTC()
	maxAge := int(expires.Sub(now).Seconds())
	if value == "" || !expires.After(now) {
		maxAge = -1
	}
	path := c.Path
	if path == "" {
		path = "/"
	}
	return &http.Cookie{Name: name, Value: value, Domain: c.Domain, Path: path, HttpOnly: true,
		Secure: !c.AllowHTTP, SameSite: http.SameSiteLaxMode, Expires: expires.UTC(), MaxAge: maxAge}
}

// names rejects invalid immutable configuration before any cookie headers are written.
func (c Cookies) names() (string, string) {
	if err := c.Validate(); err != nil {
		panic(err)
	}
	return c.wireNames()
}

// wireNames supplies the original wire names when a Project uses the stock policy.
func (c Cookies) wireNames() (string, string) {
	access, refresh := c.AccessName, c.RefreshName
	if access == "" {
		access = "auth_access"
	}
	if refresh == "" {
		refresh = "auth_refresh"
	}
	return access, refresh
}

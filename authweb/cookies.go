package authweb

import (
	"net/http"
	"strings"
	"time"
)

// Cookies configures the host, path, and names shared by an App's browser endpoints.
// The zero value uses secure, HTTP-only, SameSite=Lax cookies named auth_access
// and auth_refresh, scoped to the current host and the root path.
type Cookies struct {
	Domain      string
	Path        string
	AccessName  string
	RefreshName string
	AllowHTTP   bool
}

// SessionTokens carries the cookie values produced by a successful session transition.
// An empty RefreshToken preserves the browser's current refresh credential.
type SessionTokens struct {
	AccessToken      string `json:"-"`
	RefreshToken     string `json:"-"`
	AccessExpiresAt  time.Time
	RefreshExpiresAt time.Time
}

// String keeps bearer credentials out of diagnostic output.
func (SessionTokens) String() string { return "[redacted browser credentials]" }

// GoString keeps bearer credentials out of Go-syntax diagnostic output.
func (v SessionTokens) GoString() string { return v.String() }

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

// names supplies the original wire names when a Project uses the stock policy.
func (c Cookies) names() (string, string) {
	access, refresh := c.AccessName, c.RefreshName
	if access == "" {
		access = "auth_access"
	}
	if refresh == "" {
		refresh = "auth_refresh"
	}
	return access, refresh
}

package authweb

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"time"
)

// oauthBindingName uses the same bounded cookie names as generated Apps.
// Callback state is untrusted and must never become a literal header name.
func oauthBindingName(state string) string {
	digest := sha256.Sum256([]byte(state))
	return "auth_oauth_" + hex.EncodeToString(digest[:12])
}

// WriteOAuthBinding stores the private proof from Begin before a browser redirect.
// Each state has a separate cookie so concurrent tabs can finish independently.
// For cross-site POST callbacks, run ContinueOAuthFormPost before reading the cookie.
func (c Cookies) WriteOAuthBinding(w http.ResponseWriter, state, binding string, expires time.Time) {
	http.SetCookie(w, c.Cookie(oauthBindingName(state), binding, expires))
}

// TakeOAuthBinding reads and expires only the current flow's binding cookie.
// Missing, empty or ambiguous bindings return http.ErrNoCookie. The OAuth service
// must still verify the binding and claim the state before accepting a callback.
func (c Cookies) TakeOAuthBinding(w http.ResponseWriter, r *http.Request, state string) (string, error) {
	name := oauthBindingName(state)
	matches := r.CookiesNamed(name)
	if state == "" || len(matches) != 1 || matches[0].Value == "" {
		return "", http.ErrNoCookie
	}
	http.SetCookie(w, c.Cookie(name, "", time.Unix(0, 0)))
	return matches[0].Value, nil
}

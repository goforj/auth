// Package authtest prepares requests for testing handlers that run after authentication.
package authtest

import (
	"net/http"

	"github.com/goforj/auth"
)

// ActingAs returns a copy of a fresh test request with a principal for accountID.
// It panics for a nonpositive account ID. It skips middleware and supplies no cookies, stored session, or account profile.
// Use auth.WithPrincipal directly when a test needs a specific session ID.
func ActingAs(r *http.Request, accountID int64) *http.Request {
	if accountID <= 0 {
		panic("authtest: account ID must be positive")
	}
	return r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{AccountID: accountID, SessionID: "authtest"}))
}

package authweb

import (
	"context"
	"net/http"

	"github.com/goforj/auth"
	"github.com/goforj/auth/session"
)

// LoginHandler serves Login over net/http using the App's cookie policy and client resolver.
// The authenticate callback chooses the public profile returned in the JSON response.
func LoginHandler[Profile any](cookies Cookies, authenticate func(context.Context, auth.LoginInput) (Profile, SessionTokens, error), client func(*http.Request) session.Client) http.HandlerFunc {
	return post(func(w http.ResponseWriter, r *http.Request) {
		err := Login(JSON(w, r), auth.GrantClient(client(r)), authenticate,
			func(tokens SessionTokens) { cookies.Write(w, tokens) },
			func() { cookies.Clear(w) })
		if err != nil {
			// JSON has committed the headers. Abort the incomplete response.
			panic(http.ErrAbortHandler)
		}
	})
}

// RefreshHandler rotates the refresh cookie and returns 204 with the committed successor.
// Pass the browser service's Refresh method. A denial returns 401 and preserves both cookies.
func RefreshHandler[Result interface{ IssuedTokens() *SessionTokens }](cookies Cookies, refresh func(context.Context, string, session.Client) (Result, error), client func(*http.Request) session.Client) http.HandlerFunc {
	return post(func(w http.ResponseWriter, r *http.Request) {
		_, credential := cookies.Read(r)
		result, err := refresh(r.Context(), credential, client(r))
		if err != nil {
			rejectBrowserError(w, r, err, "refresh unavailable")
			return
		}
		pair := result.IssuedTokens()
		if pair == nil || pair.AccessToken == "" || pair.RefreshToken == "" {
			_ = reject(JSON(w, r), http.StatusInternalServerError, "refresh unavailable")
			return
		}
		cookies.Write(w, *pair)
		w.WriteHeader(http.StatusNoContent)
	})
}

// LogoutHandler revokes the session verified by Protect, then clears its cookies and returns 204.
// It returns 401 if the request has no verified principal.
func LogoutHandler(cookies Cookies, revoke func(context.Context, int64, string) error) http.HandlerFunc {
	return post(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := auth.FromContext(r.Context())
		if !ok {
			_ = reject(JSON(w, r), http.StatusUnauthorized, "unauthorized")
			return
		}
		if err := revoke(r.Context(), principal.AccountID, principal.SessionID); err != nil {
			_ = reject(JSON(w, r), http.StatusInternalServerError, "logout unavailable")
			return
		}
		cookies.Clear(w)
		w.WriteHeader(http.StatusNoContent)
	})
}

// post keeps session-changing endpoints POST-only even when mounted on a path-only router.
func post(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			_ = reject(JSON(w, r), http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		handler(w, r)
	}
}

package authweb

import (
	"context"
	"errors"
	"net/http"

	"github.com/goforj/auth"
	"github.com/goforj/auth/session"
)

// ProtectedResult exposes only verified context and committed cookie updates.
// The browser service's typed result implements this contract directly.
type ProtectedResult[Profile any] interface {
	Context(context.Context) context.Context
	IssuedTokens() *session.TokenPair
	PublicProfile() Profile
}

// Protect authenticates browser cookies before invoking a protected handler.
// Pass the browser service's Authenticate method and an App-owned client resolver
// that applies the deployment's trusted proxy policy. Denials return 401;
// operational failures return an opaque 500. Both preserve existing cookies.
func Protect[Profile any, Result ProtectedResult[Profile]](cookies Cookies, authenticate func(context.Context, string, string, session.Client) (Result, error), client func(*http.Request) session.Client) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			access, refresh := cookies.Read(r)
			result, err := authenticate(r.Context(), access, refresh, client(r))
			if err != nil {
				rejectBrowserError(w, r, err, "authentication unavailable")
				return
			}
			ctx := result.Context(r.Context())
			if _, ok := auth.FromContext(ctx); !ok {
				_ = reject(JSON(w, r), http.StatusInternalServerError, "authentication unavailable")
				return
			}
			if tokens := result.IssuedTokens(); tokens != nil {
				cookies.Write(w, *tokens)
			}
			ctx = context.WithValue(ctx, protectedProfileKey[Profile]{}, protectedProfile[Profile]{result.PublicProfile()})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// rejectBrowserError preserves the distinction between expired credentials and service failures.
func rejectBrowserError(w http.ResponseWriter, r *http.Request, err error, unavailable string) {
	if errors.Is(err, auth.ErrBrowserUnauthorized) {
		_ = reject(JSON(w, r), http.StatusUnauthorized, "unauthorized")
		return
	}
	_ = reject(JSON(w, r), http.StatusInternalServerError, unavailable)
}

// Read reads the canonical access and refresh cookies using this App's names.
// Missing or malformed cookies are absent credentials for the service to verify.
func (c Cookies) Read(r *http.Request) (access, refresh string) {
	accessName, refreshName := c.names()
	if cookie, err := r.Cookie(accessName); err == nil {
		access = cookie.Value
	}
	if cookie, err := r.Cookie(refreshName); err == nil {
		refresh = cookie.Value
	}
	return access, refresh
}

// protectedProfileKey separates public profiles by their exact Project type.
type protectedProfileKey[Profile any] struct{}

// protectedProfile retains presence even when the Project selects a nil interface profile.
type protectedProfile[Profile any] struct{ value Profile }

// ProfileFromContext reads the public profile installed by Protect.
// Authentication credentials and session storage records are never stored here.
func ProfileFromContext[Profile any](ctx context.Context) (Profile, bool) {
	profile, ok := ctx.Value(protectedProfileKey[Profile]{}).(protectedProfile[Profile])
	return profile.value, ok
}

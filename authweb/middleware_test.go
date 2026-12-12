package authweb_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authweb"
	"github.com/goforj/auth/session"
)

// middlewareProfile represents a Project's credential-free public account view.
type middlewareProfile struct{ DisplayName string }

// middlewareResult exercises the HTTP contract without selecting a database driver.
type middlewareResult[P any] struct {
	Principal auth.Principal
	Profile   P
	Tokens    *session.TokenPair
}

// Context preserves the caller's request values when attaching a verified principal.
func (r middlewareResult[P]) Context(ctx context.Context) context.Context {
	return auth.WithPrincipal(ctx, r.Principal)
}

// PublicProfile supplies the App's public view to the handler.
func (r middlewareResult[P]) PublicProfile() P { return r.Profile }

// IssuedTokens distinguishes unchanged sessions from a renewal.
func (r middlewareResult[P]) IssuedTokens() *session.TokenPair { return r.Tokens }

// middlewareContextKey carries App-owned request state through authentication.
type middlewareContextKey struct{}

// TestProtectSuccess preserves the caller's context and publishes only committed cookie changes.
func TestProtectSuccess(t *testing.T) {
	for _, mode := range []string{"unchanged", "access only", "successor"} {
		t.Run(mode, func(t *testing.T) {
			cookies := authweb.Cookies{AccessName: "staff_access", RefreshName: "staff_refresh", Path: "/staff"}
			result := middlewareResult[middlewareProfile]{Principal: auth.Principal{AccountID: 7, SessionID: "session"}, Profile: middlewareProfile{"Alice"}}
			if mode != "unchanged" {
				result.Tokens = &session.TokenPair{AccessToken: "new-access", AccessExpiresAt: time.Now().Add(time.Hour)}
				if mode == "successor" {
					result.Tokens.RefreshToken, result.Tokens.RefreshExpiresAt = "new-refresh", time.Now().Add(time.Hour)
				}
			}
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), middlewareContextKey{}, "App state"))
			defer cancel()
			r := httptest.NewRequest(http.MethodGet, "/staff/private", nil).WithContext(ctx)
			r.Header.Set("X-Forwarded-For", "untrusted-address")
			r.AddCookie(&http.Cookie{Name: "staff_access", Value: "present-access"})
			r.AddCookie(&http.Cookie{Name: "staff_refresh", Value: "present-refresh"})
			called := false
			authenticate := func(got context.Context, access, refresh string, client session.Client) (middlewareResult[middlewareProfile], error) {
				if got != ctx || access != "present-access" || refresh != "present-refresh" || client.IPAddress != "trusted-address" || client.UserAgent != "trusted-agent" {
					t.Fatal("lost request credentials, context, or App-selected client")
				}
				return result, nil
			}
			// Both generic arguments are inferred from the real browser result contract.
			handler := authweb.Protect(cookies, authenticate, func(*http.Request) session.Client {
				return session.Client{UserAgent: "trusted-agent", IPAddress: "trusted-address"}
			})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				profile, ok := authweb.ProfileFromContext[middlewareProfile](r.Context())
				principal, verified := auth.FromContext(r.Context())
				if !ok || profile.DisplayName != "Alice" || !verified || principal != result.Principal || r.Context().Value(middlewareContextKey{}) != "App state" {
					t.Fatal("missing public profile, principal, or App context")
				}
				if _, ok := authweb.ProfileFromContext[string](r.Context()); ok {
					t.Fatal("different profile type collided")
				}
				cancel()
				if r.Context().Err() != context.Canceled {
					t.Fatal("lost caller cancellation")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			want := map[string]int{"unchanged": 0, "access only": 1, "successor": 2}[mode]
			if !called || w.Code != http.StatusNoContent || len(w.Result().Cookies()) != want || w.Body.Len() != 0 {
				t.Fatal("unexpected handler response or cookie publication")
			}
			for _, cookie := range w.Result().Cookies() {
				if cookie.Path != "/staff" || !cookie.HttpOnly || !cookie.Secure {
					t.Fatal("lost App cookie policy")
				}
			}
		})
	}
}

// TestProtectFailure never invokes the handler or changes credentials after failed authentication.
func TestProtectFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		err       error
		principal auth.Principal
		status    int
		message   string
	}{
		{"denied", fmt.Errorf("wrapped: %w", auth.ErrBrowserUnauthorized), auth.Principal{}, http.StatusUnauthorized, "unauthorized"},
		{"unavailable", errors.New("database password secret"), auth.Principal{}, http.StatusInternalServerError, "authentication unavailable"},
		{"missing principal", nil, auth.Principal{}, http.StatusInternalServerError, "authentication unavailable"},
		{"invalid account", nil, auth.Principal{AccountID: -1, SessionID: "session"}, http.StatusInternalServerError, "authentication unavailable"},
		{"invalid session", nil, auth.Principal{AccountID: 1}, http.StatusInternalServerError, "authentication unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authenticate := func(context.Context, string, string, session.Client) (middlewareResult[middlewareProfile], error) {
				return middlewareResult[middlewareProfile]{Principal: tc.principal, Tokens: &session.TokenPair{AccessToken: "secret"}}, tc.err
			}
			handler := authweb.Protect(authweb.Cookies{}, authenticate, func(*http.Request) session.Client { return session.Client{} })(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("failed authentication invoked next") }))
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/private", nil))
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.message) || strings.Contains(w.Body.String(), "secret") || len(w.Result().Cookies()) != 0 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("incorrect failure response: %d %s", w.Code, w.Body.String())
			}
		})
	}
	if _, ok := authweb.ProfileFromContext[middlewareProfile](context.Background()); ok {
		t.Fatal("unprotected context had profile")
	}
}

// TestReadCookies treats absent and malformed credentials as inputs for service verification.
func TestReadCookies(t *testing.T) {
	for _, header := range []string{"", "unrelated=value", "auth_access=access; auth_refresh=refresh", "auth_access=bad\x01; auth_refresh=refresh"} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Cookie", header)
		access, refresh := (authweb.Cookies{}).Read(r)
		wantAccess, wantRefresh := "", ""
		if header == "auth_access=access; auth_refresh=refresh" {
			wantAccess, wantRefresh = "access", "refresh"
		} else if strings.Contains(header, "bad") {
			wantRefresh = "refresh"
		}
		if access != wantAccess || refresh != wantRefresh {
			t.Fatal("unexpected canonical cookie values")
		}
	}
}

// TestProtectNilPublicProfile keeps successful verification independent of optional public profile content.
func TestProtectNilPublicProfile(t *testing.T) {
	authenticate := func(context.Context, string, string, session.Client) (middlewareResult[any], error) {
		return middlewareResult[any]{Principal: auth.Principal{AccountID: 1, SessionID: "session"}}, nil
	}
	handler := authweb.Protect(authweb.Cookies{}, authenticate, func(*http.Request) session.Client { return session.Client{} })(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		profile, ok := authweb.ProfileFromContext[any](r.Context())
		if !ok || profile != nil {
			t.Fatal("nil public profile lost its authenticated presence")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/private", nil))
	if w.Code != http.StatusNoContent {
		t.Fatal("nil public profile prevented handler")
	}
}

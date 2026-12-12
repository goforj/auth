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

// TestLoginHandler exercises the cookie policy and the App's choice of public profile.
func TestLoginHandler(t *testing.T) {
	cookies := authweb.Cookies{AccessName: "member_access", RefreshName: "member_refresh"}
	for _, tc := range []struct {
		name            string
		err             error
		status, cookies int
	}{
		{"signed in", nil, 200, 2},
		{"bad credentials", auth.ErrInvalidCredentials, 401, 2},
		{"locked", auth.ErrAccountLocked, 423, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/login", strings.NewReader(`{"login":"alice","password":"test"}`))
			r.Header.Set("Content-Type", "application/json")
			client := func(got *http.Request) session.Client {
				if got != r {
					t.Fatal("lost request")
				}
				return session.Client{IPAddress: "peer"}
			}
			login := func(ctx context.Context, input auth.LoginInput) (string, authweb.SessionTokens, error) {
				if ctx != r.Context() || input.Login != "alice" || input.IPAddress != "peer" {
					t.Fatal("lost login input")
				}
				expires := time.Now().Add(time.Hour)
				return "Alice", session.TokenPair{AccessToken: "a", RefreshToken: "r", AccessExpiresAt: expires, RefreshExpiresAt: expires}, tc.err
			}
			w := httptest.NewRecorder()
			authweb.LoginHandler(cookies, login, client).ServeHTTP(w, r)
			got := w.Result().Cookies()
			if w.Code != tc.status || len(got) != tc.cookies {
				t.Fatalf("status %d, cookie count %d", w.Code, len(got))
			}
			if len(got) > 0 && (got[0].Name != "member_access" || got[1].Name != "member_refresh") {
				t.Fatal("wrong cookie scope")
			}
			if tc.err == nil && (!strings.Contains(w.Body.String(), `"user":"Alice"`) || got[0].Value != "a" || got[1].Value != "r") {
				t.Fatal("missing profile or issued cookies")
			}
			if tc.err == auth.ErrInvalidCredentials && (got[0].MaxAge != -1 || got[1].MaxAge != -1) {
				t.Fatal("cookies not cleared")
			}
		})
	}
}

// TestLoginHandlerAbortsIncompleteResponse prevents encoding failures from looking like a completed login.
func TestLoginHandlerAbortsIncompleteResponse(t *testing.T) {
	defer func() {
		if recover() != http.ErrAbortHandler {
			t.Fatal("expected net/http to abort the response")
		}
	}()
	r := httptest.NewRequest("POST", "/login", strings.NewReader(`{"login":"alice","password":"test"}`))
	r.Header.Set("Content-Type", "application/json")
	login := func(context.Context, auth.LoginInput) (chan int, authweb.SessionTokens, error) {
		return make(chan int), authweb.SessionTokens{}, nil
	}
	authweb.LoginHandler(authweb.Cookies{}, login, func(*http.Request) session.Client { return session.Client{} }).ServeHTTP(httptest.NewRecorder(), r)
}

// TestBrowserHandlersRequirePost mounts each handler without a method-aware router.
func TestBrowserHandlersRequirePost(t *testing.T) {
	cookies := authweb.Cookies{}
	for name, handler := range map[string]http.Handler{
		"login":   authweb.LoginHandler[string](cookies, nil, nil),
		"refresh": authweb.RefreshHandler[refreshResult](cookies, nil, nil),
		"logout":  authweb.LogoutHandler(cookies, nil),
	} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
			if w.Code != 405 || w.Header().Get("Allow") != "POST" || len(w.Result().Cookies()) != 0 {
				t.Fatal("expected POST-only endpoint")
			}
		})
	}
}

// refreshResult demonstrates that the refresh endpoint also accepts Project-owned result types.
type refreshResult struct{ pair *authweb.SessionTokens }

// IssuedTokens exposes the credentials committed by a custom refresh operation.
func (r refreshResult) IssuedTokens() *authweb.SessionTokens { return r.pair }

// TestRefreshHandler checks that failures cannot overwrite a browser's usable credentials.
func TestRefreshHandler(t *testing.T) {
	expires := time.Now().Add(time.Hour)
	pair := &session.TokenPair{AccessToken: "new-a", RefreshToken: "new-r", AccessExpiresAt: expires, RefreshExpiresAt: expires}
	for _, tc := range []struct {
		name   string
		pair   *session.TokenPair
		err    error
		status int
	}{
		{"rotated", pair, nil, 204},
		{"denied", pair, fmt.Errorf("private: %w", auth.ErrBrowserUnauthorized), 401},
		{"failed", pair, errors.New("private"), 500},
		{"missing pair", nil, nil, 500},
		{"missing access", &session.TokenPair{RefreshToken: "r"}, nil, 500},
		{"missing successor", &session.TokenPair{AccessToken: "a"}, nil, 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cookies := authweb.Cookies{AccessName: "member_access", RefreshName: "member_refresh"}
			r := httptest.NewRequest("POST", "/refresh", nil)
			r.AddCookie(&http.Cookie{Name: "member_refresh", Value: "current"})
			client := func(*http.Request) session.Client { return session.Client{IPAddress: "peer"} }
			refresh := func(ctx context.Context, credential string, client session.Client) (refreshResult, error) {
				if ctx != r.Context() || credential != "current" || client.IPAddress != "peer" {
					t.Fatal("lost refresh inputs")
				}
				return refreshResult{tc.pair}, tc.err
			}
			w := httptest.NewRecorder()
			authweb.RefreshHandler(cookies, refresh, client).ServeHTTP(w, r)
			got := w.Result().Cookies()
			if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "private") {
				t.Fatalf("invalid refresh response: %d", w.Code)
			}
			if tc.status == 204 {
				if w.Body.Len() != 0 || len(got) != 2 || got[0].Value != "new-a" || got[1].Value != "new-r" {
					t.Fatal("missing successor cookies")
				}
			} else if len(got) != 0 {
				t.Fatal("failed refresh wrote cookies")
			}
		})
	}
}

// TestLogoutHandler requires a verified session and successful revocation before clearing cookies.
func TestLogoutHandler(t *testing.T) {
	for _, tc := range []struct {
		name     string
		verified bool
		err      error
		status   int
	}{
		{"missing principal", false, nil, 401},
		{"store failed", true, errors.New("private"), 500},
		{"revoked", true, nil, 204},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/logout?account_id=99&session_id=other", nil)
			if tc.verified {
				r = r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{AccountID: 7, SessionID: "current"}))
			}
			called := false
			revoke := func(ctx context.Context, account int64, sessionID string) error {
				called = true
				if ctx != r.Context() || account != 7 || sessionID != "current" {
					t.Fatal("wrong session")
				}
				return tc.err
			}
			w := httptest.NewRecorder()
			authweb.LogoutHandler(authweb.Cookies{}, revoke).ServeHTTP(w, r)
			got := w.Result().Cookies()
			if called != tc.verified || w.Code != tc.status || strings.Contains(w.Body.String(), "private") {
				t.Fatalf("invalid logout response: %d", w.Code)
			}
			if tc.status == 204 {
				if w.Body.Len() != 0 || len(got) != 2 || got[0].MaxAge != -1 || got[1].MaxAge != -1 {
					t.Fatal("logout did not expire both cookies")
				}
			} else if len(got) != 0 {
				t.Fatal("failed logout cleared cookies")
			}
		})
	}
}

// TestLoginWithCookiesExchange keeps the public JSON adapter usable without changing its return type.
func TestLoginWithCookiesExchange(t *testing.T) {
	r := httptest.NewRequest("POST", "/login", strings.NewReader(`{"login":"alice","password":"test"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	exchange := authweb.JSON(w, r)
	calls := 0
	login := func(context.Context, auth.LoginInput) (string, authweb.SessionTokens, error) {
		calls++
		return "", authweb.SessionTokens{}, auth.ErrInvalidCredentials
	}
	withoutWriter := struct{ authweb.Exchange }{exchange}
	if err := authweb.LoginWithCookies(withoutWriter, authweb.Cookies{}, auth.GrantClient{}, login); err == nil || calls != 0 {
		t.Fatal("a missing response writer must fail before consuming the login")
	}
	if err := authweb.LoginWithCookies(exchange, authweb.Cookies{}, auth.GrantClient{}, login); err != nil || calls != 1 || w.Code != 401 || len(w.Result().Cookies()) != 2 {
		t.Fatalf("JSON cookie handling failed: %v", err)
	}
}

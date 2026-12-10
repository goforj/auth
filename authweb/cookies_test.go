package authweb_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth/authweb"
)

// TestCookieScopeAndRotation preserves the canonical browser credential after access-only renewal.
func TestCookieScopeAndRotation(t *testing.T) {
	expires := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	for _, tc := range []struct {
		policy                        authweb.Cookies
		access, refresh, path, domain string
		secure                        bool
	}{
		{authweb.Cookies{}, "auth_access", "auth_refresh", "/", "", true},
		{authweb.Cookies{Domain: "example.test", Path: "/staff", AccessName: "staff_access", RefreshName: "staff_refresh", AllowHTTP: true}, "staff_access", "staff_refresh", "/staff", "example.test", false},
	} {
		tokens := authweb.SessionTokens{AccessToken: "access-secret", RefreshToken: "refresh-secret", AccessExpiresAt: expires, RefreshExpiresAt: expires}
		if b, err := json.Marshal(tokens); err != nil || strings.Contains(string(b), "secret") || strings.Contains(fmt.Sprintf("%v %#v", tokens, tokens), "secret") {
			t.Fatal("diagnostic credentials exposed")
		}
		w := httptest.NewRecorder()
		tc.policy.Write(w, tokens)
		cookies := w.Result().Cookies()
		if len(cookies) != 2 || cookies[0].Name != tc.access || cookies[0].Value != tokens.AccessToken || cookies[1].Name != tc.refresh || cookies[1].Value != tokens.RefreshToken {
			t.Fatal("issued different browser credentials")
		}
		for _, c := range cookies {
			if !c.HttpOnly || c.Secure != tc.secure || c.SameSite != http.SameSiteLaxMode || c.Domain != tc.domain || c.Path != tc.path || !c.Expires.Equal(expires) || c.MaxAge <= 0 {
				t.Fatalf("unexpected cookie scope for %s", c.Name)
			}
		}
		w = httptest.NewRecorder()
		tokens.RefreshToken = ""
		tc.policy.Write(w, tokens)
		if got := w.Result().Cookies(); len(got) != 1 || got[0].Name != tc.access {
			t.Fatal("access-only response rewrote browser refresh cookie")
		}
		w = httptest.NewRecorder()
		tc.policy.Clear(w)
		cookies = w.Result().Cookies()
		if len(cookies) != 2 || cookies[0].Name != tc.access || cookies[1].Name != tc.refresh {
			t.Fatal("cleared different cookie names")
		}
		for _, c := range cookies {
			if c.Value != "" || c.MaxAge >= 0 || !c.Expires.Equal(time.Unix(0, 0)) || c.Domain != tc.domain || c.Path != tc.path {
				t.Fatal("cookie deletion scope changed")
			}
		}
		if tc.policy.Cookie("test", "expired", time.Unix(0, 0)).MaxAge >= 0 {
			t.Fatal("past deadline did not expire cookie")
		}
	}
}

// TestCookieNameValidation rejects ambiguous or invalid wire names before emitting partial credentials.
func TestCookieNameValidation(t *testing.T) {
	for _, policy := range []authweb.Cookies{
		{},
		{AccessName: "access", RefreshName: "refresh"},
		{AccessName: "session", RefreshName: "Session"},
		{AccessName: "!#$%&'*+-.^_`|~09Az", RefreshName: "refresh"},
	} {
		if err := policy.Validate(); err != nil {
			t.Fatalf("valid names rejected: %v", err)
		}
	}
	invalid := []authweb.Cookies{
		{AccessName: "same", RefreshName: "same"},
		{AccessName: "auth_refresh"},
		{RefreshName: "auth_access"},
	}
	for _, name := range []string{" ", "access token", "access;token", "access=token", "access/token", "access:token", "access,token", "access\"token", "access\\token", "access(token)", "access[token]", "access{token}", "access?token", "access@token", "access\ttoken", "access\rtoken", "access\ntoken", "access\x00token", "access\x7ftoken", "accès"} {
		invalid = append(invalid, authweb.Cookies{AccessName: name}, authweb.Cookies{RefreshName: name})
	}
	for i, policy := range invalid {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			if err := policy.Validate(); err == nil {
				t.Fatal("invalid names accepted")
			}
			for name, operation := range map[string]func(http.ResponseWriter){
				"write": func(w http.ResponseWriter) {
					policy.Write(w, authweb.SessionTokens{AccessToken: "access", RefreshToken: "refresh", AccessExpiresAt: time.Now().Add(time.Hour), RefreshExpiresAt: time.Now().Add(time.Hour)})
				},
				"clear": func(w http.ResponseWriter) { policy.Clear(w) },
				"read": func(http.ResponseWriter) {
					policy.Read(httptest.NewRequest(http.MethodGet, "/", nil))
				},
				"cookie": func(http.ResponseWriter) { policy.Cookie("oauth_state", "state", time.Now().Add(time.Hour)) },
			} {
				t.Run(name, func(t *testing.T) {
					w := httptest.NewRecorder()
					defer func() {
						if recover() == nil {
							t.Fatal("invalid configuration did not fail fast")
						}
						if len(w.Header().Values("Set-Cookie")) != 0 {
							t.Fatal("invalid configuration wrote partial credentials")
						}
					}()
					operation(w)
				})
			}
		})
	}
}

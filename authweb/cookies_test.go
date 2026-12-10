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

package nativeorm

import (
	"crypto/rand"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"example.com/nativeorm/app"
	"github.com/goforj/auth"
	"github.com/goforj/auth/ormauth"
	"github.com/goforj/auth/session"
)

// TestBrowser checks cookie rotation and cross-instance revocation over loopback HTTP.
func TestBrowser(t *testing.T) {
	db := openFixture(t)
	key, err := session.NewAccessTokens([]byte(rand.Text()))
	if err != nil {
		t.Fatal(err)
	}
	store := newStore(db)
	password := rand.Text()
	if _, err := store.CreateLocal(t.Context(), auth.PasswordPolicy{}, auth.LocalCredentials{Username: "viewer", Email: "viewer@example.test", Password: password, Active: true}); err != nil {
		t.Fatal(err)
	}
	policy := ormauth.BrowserPolicy{
		AccessTTL:     15 * time.Minute,
		IdleTimeout:   2 * time.Hour,
		WriteInterval: 5 * time.Minute,
	}
	first := httptest.NewServer(app.Routes(store.Browser(key, policy)))
	defer first.Close()
	second := httptest.NewServer(app.Routes(newStore(db).Browser(key, policy)))
	defer second.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	check := func(base, method, path, body string, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s: %d, want %d", path, resp.StatusCode, want)
		}
	}
	check(first.URL, "POST", "/login", `{"login":"viewer","password":"`+password+`"}`, 200)
	check(second.URL, "GET", "/me", "", 204)
	check(second.URL, "POST", "/refresh", "", 204)
	check(first.URL, "POST", "/logout", "", 204)
	check(second.URL, "GET", "/me", "", 401)
}

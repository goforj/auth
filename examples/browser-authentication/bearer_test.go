package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authweb"
	"github.com/goforj/auth/examples/internal/demo"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// TestSessionlessAccount uses the ordinary login route and a Project-owned key lookup on the same server.
func TestSessionlessAccount(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	pool.SetMaxOpenConns(1)
	if err := db.Exec(demo.Accounts).Error; err != nil {
		t.Fatal(err)
	}
	browser, err := browserRoutes(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	type record struct {
		account int64
		until   time.Time
		revoked bool
	}
	now := time.Unix(2000000000, 0)
	keys := map[[32]byte]record{}
	add := func(key string, id int64, ttl time.Duration, revoked bool) {
		keys[sha256.Sum256([]byte(key))] = record{id, now.Add(ttl), revoked}
	}
	add("valid", 1, time.Hour, false)
	add("expired", 1, 0, false)
	add("revoked", 1, time.Hour, true)
	add("disabled", 2, time.Hour, false)
	enabled := map[int64]bool{1: true}
	verify := func(ctx context.Context, key string) (int64, error) {
		if _, ok := auth.FromContext(ctx); ok {
			t.Fatal("bearer lookup inherited a session")
		}
		if key == "outage" {
			return 0, errors.New("private verifier failure")
		}
		row, ok := keys[sha256.Sum256([]byte(key))]
		if !ok || row.revoked || !now.Before(row.until) || !enabled[row.account] {
			return 0, nil
		}
		return row.account, nil
	}
	app := withBearer(browser, authweb.Cookies{}, verify)
	login := httptest.NewRequest(http.MethodPost, "https://app.example.test/login", strings.NewReader(`{"login":"alice","password":"example-only password"}`))
	login.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.ServeHTTP(response, login)
	cookies := response.Result().Cookies()
	if response.Code != 200 || len(cookies) != 2 {
		t.Fatal("browser login failed")
	}
	for _, tc := range []struct {
		path    string
		header  []string
		browser bool
		want    int
	}{
		{"/account", nil, false, 401},
		{"/account", []string{"Basic valid"}, false, 401},
		{"/account", []string{"Bearer "}, false, 401},
		{"/account", []string{"Bearer valid,other"}, false, 401},
		{"/account", []string{"Bearer valid", "Bearer valid"}, false, 401},
		{"/account", []string{"Bearer unknown"}, false, 401},
		{"/account", []string{"Bearer expired"}, false, 401},
		{"/account", []string{"Bearer revoked"}, false, 401},
		{"/account", []string{"Bearer disabled"}, false, 401},
		{"/account", []string{"Bearer outage"}, false, 503},
		{"/account", []string{"Bearer valid"}, false, 200},
		{"/account", []string{"Bearer valid"}, true, 401},
		{"/account", []string{"Bearer revoked"}, true, 401},
		{"/refresh", []string{"Bearer valid"}, false, 401},
		{"/logout", []string{"Bearer valid"}, false, 401},
		{"/refresh", []string{"Bearer valid"}, true, 401},
		{"/logout", []string{"Bearer valid"}, true, 401},
		{"/account", nil, true, 200},
	} {
		method := http.MethodGet
		if tc.path != "/account" {
			method = http.MethodPost
		}
		r := httptest.NewRequest(method, "https://app.example.test"+tc.path, nil)
		for _, value := range tc.header {
			r.Header.Add("Authorization", value)
		}
		if tc.browser {
			for _, cookie := range cookies {
				r.AddCookie(cookie)
			}
		}
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, r)
		if rec.Code != tc.want || (rec.Code == 200 && rec.Body.String() != "Account 1\n") || strings.Contains(rec.Body.String(), "private") || len(rec.Result().Cookies()) != 0 {
			t.Fatalf("%s browser=%v got %d, want %d without cookie changes", tc.path, tc.browser, rec.Code, tc.want)
		}
	}
}

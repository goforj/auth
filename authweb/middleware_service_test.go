package authweb_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/authweb"
	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// TestProtectRealBrowserService exercises direct method wiring with authoritative SQLite session transitions.
func TestProtectRealBrowserService(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "browser.sqlite")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.AutoMigrate(&gormsession.Record{}); err != nil {
		t.Fatal(err)
	}
	migration, err := os.ReadFile("../authgorm/migrations/000004_browser_sessions.sqlite.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range strings.Split(string(migration), ";") {
		if strings.TrimSpace(statement) != "" {
			if err := db.Exec(statement).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := db.Exec("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, email TEXT, display_name TEXT, active BOOLEAN, last_seen_at DATETIME, updated_at DATETIME)").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO users (id, username, email, display_name, active) VALUES (1, 'alice', 'alice@example.test', 'Alice', true)").Error; err != nil {
		t.Fatal(err)
	}
	open := func() (*gorm.DB, error) { return db, nil }
	client := session.Client{UserAgent: "App-selected-agent", IPAddress: "127.0.0.1"}
	row, refresh, err := gormsession.NewBrowser(open, 0).Create(context.Background(), 1, time.Hour, client)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := session.NewAccessTokens([]byte("disposable-middleware-test-signing-key"))
	if err != nil {
		t.Fatal(err)
	}
	access, err := signer.Sign(session.Access{AccountID: 1, SessionID: row.ID, ExpiresAt: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	browser := authgorm.NewBrowserAuthentication(open, authgorm.DefaultBrowserAccounts(db), signer, authgorm.BrowserPolicy{SessionTTL: time.Minute})
	calls := 0
	// The real method value supplies both generic types without a wrapper or HTTP-aware service.
	handler := authweb.Protect(authweb.Cookies{}, browser.Authenticate, func(*http.Request) session.Client { return client })(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		profile, ok := authweb.ProfileFromContext[authgorm.BrowserProfile](r.Context())
		principal, verified := auth.FromContext(r.Context())
		if !ok || profile.DisplayName != "Alice" || !verified || principal.AccountID != 1 || principal.SessionID != row.ID {
			t.Fatal("real service lost its verified Project profile or principal")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	request := func(accessValue, refreshValue string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/private", nil)
		r.AddCookie(&http.Cookie{Name: "auth_access", Value: accessValue})
		r.AddCookie(&http.Cookie{Name: "auth_refresh", Value: refreshValue})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if w := request(access, ""); w.Code != http.StatusNoContent || len(w.Result().Cookies()) != 0 {
		t.Fatal("valid access changed credentials or failed")
	}
	if w := request("expired", refresh.Encode()); w.Code != http.StatusNoContent || len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].Name != "auth_access" {
		t.Fatal("real protected recovery failed to publish access-only renewal")
	}
	// Recovery can renew access before the logout operation sees the verified principal.
	cookies := authweb.Cookies{}
	store := gormsession.New(open, 0)
	protect := authweb.Protect(cookies, browser.Authenticate, func(*http.Request) session.Client { return client })
	logout := func(accessValue string, revoke func(context.Context, int64, string) error) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://example.test/logout", nil)
		r.AddCookie(&http.Cookie{Name: "auth_access", Value: accessValue})
		r.AddCookie(&http.Cookie{Name: "auth_refresh", Value: refresh.Encode()})
		w := httptest.NewRecorder()
		protect(authweb.LogoutHandler(cookies, revoke)).ServeHTTP(w, r)
		return w
	}
	failed := logout("expired", func(ctx context.Context, accountID int64, sessionID string) error {
		if accountID != 1 || sessionID != row.ID {
			t.Fatal("logout targeted another session")
		}
		return errors.New("private database failure")
	})
	updates := failed.Result().Cookies()
	if failed.Code != http.StatusInternalServerError || strings.Contains(failed.Body.String(), "private") ||
		len(updates) != 1 || updates[0].Name != "auth_access" || updates[0].MaxAge <= 0 {
		t.Fatal("failed logout must preserve the committed access renewal")
	}
	renewed := updates[0].Value
	if _, err := store.Authenticate(t.Context(), signer, renewed); err != nil {
		t.Fatalf("renewed access unusable after failed logout: %v", err)
	}
	retried := logout(renewed, store.Revoke)
	cleared := retried.Result().Cookies()
	if retried.Code != http.StatusNoContent || len(cleared) != 2 || cleared[0].MaxAge != -1 || cleared[1].MaxAge != -1 {
		t.Fatal("successful logout retry must expire both cookies")
	}
	if _, err := store.Authenticate(t.Context(), signer, renewed); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("retry left the renewed session active: %v", err)
	}
	if w := request(access, refresh.Encode()); w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 || calls != 2 {
		t.Fatal("revoked session reached protected handler")
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	if w := request(access, refresh.Encode()); w.Code != http.StatusInternalServerError || len(w.Result().Cookies()) != 0 || calls != 2 {
		t.Fatal("database outage became denial or reached protected handler")
	}
}

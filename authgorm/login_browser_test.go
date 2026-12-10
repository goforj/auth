package authgorm_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/session/gormsession"
)

// TestBrowserLoginOptIn keeps initial metadata in the login transaction and leaves ordinary login schema-compatible.
func TestBrowserLoginOptIn(t *testing.T) {
	db, input := loginDB(t)
	login := localLogin(db, auth.LoginPolicy{})
	if _, err := login.WithBrowserSessions(time.Hour).Authenticate(context.Background(), input); err == nil {
		t.Fatal("browser login accepted an unmigrated schema")
	}
	var count int64
	if err := db.Model(&gormsession.Record{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("failed browser login left sessions: %d %v", count, err)
	}
	var user loginUser
	if err := db.First(&user, 1).Error; err != nil || user.LastLoginAt != nil {
		t.Fatalf("failed browser login changed account state: %v", err)
	}
	if _, err := login.Authenticate(context.Background(), input); err != nil {
		t.Fatalf("opt-in changed the original legacy authenticator: %v", err)
	}
	inputSQL, err := os.ReadFile("migrations/000004_browser_sessions.sqlite.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range strings.Split(string(inputSQL), ";") {
		if strings.TrimSpace(statement) != "" {
			if err := db.Exec(statement).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	result, err := login.WithBrowserSessions(time.Hour).Authenticate(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	var metadata struct {
		BrowserRefreshExpiresAt *time.Time
		BrowserRefreshTokenHash string
	}
	if err := db.Table("auth_sessions").Where("id = ?", result.Refresh.SessionID()).Take(&metadata).Error; err != nil {
		t.Fatal(err)
	}
	if metadata.BrowserRefreshExpiresAt == nil || !metadata.BrowserRefreshExpiresAt.Equal(result.ExpiresAt) || metadata.BrowserRefreshTokenHash != result.Refresh.Digest() {
		t.Fatal("initial cookie lifetime was not committed with login")
	}
}

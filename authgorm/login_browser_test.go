package authgorm_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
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

// TestBrowserLoginCallback verifies claims, expiry policy, and rollback before credentials reach HTTP.
func TestBrowserLoginCallback(t *testing.T) {
	db, input := loginDB(t)
	login := localLogin(db, auth.LoginPolicy{})
	failure := errors.New("signing unavailable")
	broken := login.BrowserLogin(browserSignerFailure{failure: failure}, time.Minute)
	name, pair, err := broken(t.Context(), input)
	if !errors.Is(err, failure) || name != "" || pair != (session.TokenPair{}) {
		t.Fatalf("unexpected signing failure: %v", err)
	}
	var count int64
	if err := db.Model(&gormsession.Record{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("failed signing left %d sessions: %v", count, err)
	}
	var user loginUser
	if err := db.First(&user, 1).Error; err != nil || user.LastLoginAt != nil {
		t.Fatalf("failed signing changed login time: %v", err)
	}
	signer, err := session.NewAccessTokens([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ttl := range []time.Duration{0, 5 * time.Minute} {
		callback := login.BrowserLogin(signer, ttl)
		start := time.Now()
		name, pair, err := callback(t.Context(), input)
		if err != nil || name != "Alice" {
			t.Fatalf("login returned %q, %v", name, err)
		}
		if ttl == 0 {
			ttl = 15 * time.Minute
		}
		if pair.AccessExpiresAt.Before(start.Add(ttl)) || pair.AccessExpiresAt.After(time.Now().Add(ttl)) || !pair.RefreshExpiresAt.After(pair.AccessExpiresAt) {
			t.Fatal("unexpected credential lifetimes")
		}
		refresh, err := session.ParseRefreshToken(pair.RefreshToken)
		if err != nil {
			t.Fatal(err)
		}
		access, err := signer.Verify(pair.AccessToken)
		if err != nil || access.AccountID != 1 || access.Username != name || access.SessionID != refresh.SessionID() {
			t.Fatalf("unexpected access claims: %v", err)
		}
	}
	input.Password = "wrong"
	if name, pair, err := broken(t.Context(), input); !errors.Is(err, auth.ErrInvalidCredentials) || name != "" || pair != (session.TokenPair{}) {
		t.Fatalf("bad credentials should not reach signing: %v", err)
	}
}

// TestBrowserLoginCommitFailure holds the constraint error until after access signing succeeds.
func TestBrowserLoginCommitFailure(t *testing.T) {
	db, input := loginDB(t)
	for _, statement := range []string{
		"CREATE TABLE delayed_check (user_id INTEGER REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED)",
		"CREATE TRIGGER check_login AFTER INSERT ON auth_sessions BEGIN INSERT INTO delayed_check VALUES (-1); END",
	} {
		if err := db.Exec(statement).Error; err != nil {
			t.Fatal(err)
		}
	}
	signer, err := session.NewAccessTokens([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	callback := localLogin(db, auth.LoginPolicy{}).BrowserLogin(signer, time.Minute)
	name, pair, err := callback(t.Context(), input)
	if err == nil || !strings.Contains(err.Error(), "FOREIGN KEY") || name != "" || pair != (session.TokenPair{}) {
		t.Fatalf("commit failure must withhold both credentials and the username: %v", err)
	}
	var count int64
	if err := db.Model(&gormsession.Record{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("failed commit left %d sessions: %v", count, err)
	}
}

// TestBrowserProfilePreparation checks the real session is visible to the profile read before commit.
func TestBrowserProfilePreparation(t *testing.T) {
	db, input := loginDB(t)
	login := localLogin(db, auth.LoginPolicy{})
	signer, err := session.NewAccessTokens([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("profile unavailable")
	var principal auth.Principal
	prepare := func(tx *gorm.DB, id auth.Principal) error {
		var row gormsession.Record
		if err := tx.Where("id = ? AND user_id = ?", id.SessionID, id.AccountID).Take(&row).Error; err != nil {
			return err
		}
		principal = id
		return failure
	}
	name, pair, err := login.AuthenticateBrowser(t.Context(), input, signer, time.Minute, prepare)
	if !errors.Is(err, failure) || name != "" || pair != (session.TokenPair{}) || principal.AccountID != 1 {
		t.Fatalf("unexpected preparation failure: %v", err)
	}
	var count int64
	if err := db.Model(&gormsession.Record{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("failed profile left %d sessions: %v", count, err)
	}
	failure = nil
	name, pair, err = login.AuthenticateBrowser(t.Context(), input, signer, time.Minute, prepare)
	if err != nil || name != "Alice" {
		t.Fatalf("profile retry: %v", err)
	}
	access, err := signer.Verify(pair.AccessToken)
	if err != nil || access.SessionID != principal.SessionID || access.AccountID != principal.AccountID {
		t.Fatalf("committed identity mismatch: %v", err)
	}
}

// Package main demonstrates reusable browser authentication with an application-owned typed profile.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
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

// exampleSession owns the example's optional browser schema; library construction never migrates it.
type exampleSession struct {
	Record                    gormsession.Record `gorm:"embedded"`
	BrowserRefreshExpiresAt   *time.Time
	BrowserRefreshTokenHash   string
	PreviousRefreshTokenHash  string
	PreviousRefreshValidUntil *time.Time
	PreviousRefreshUserAgent  string
	PreviousRefreshIPAddress  string
}

// TableName keeps this example's schema aligned with the Project-owned auth session table.
func (exampleSession) TableName() string { return "auth_sessions" }

// main runs the complete browser boundary against an isolated application-owned database.
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

// run starts after the App has authenticated its account and owns its schema and access signing key.
func run() error {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		return err
	}
	pool, err := db.DB()
	if err != nil {
		return err
	}
	defer pool.Close()
	pool.SetMaxOpenConns(1)
	if err := db.Exec("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, email TEXT, display_name TEXT, active BOOLEAN, last_seen_at DATETIME, updated_at DATETIME)").Error; err != nil {
		return err
	}
	if err := db.Exec("INSERT INTO users (id, username, email, display_name, active) VALUES (42, 'alice', 'alice@example.test', 'Alice', true)").Error; err != nil {
		return err
	}
	if err := db.AutoMigrate(&exampleSession{}); err != nil {
		return err
	}
	ctx := context.Background()
	open := func() (*gorm.DB, error) { return db, nil }
	client := gormsession.Client{UserAgent: "Example browser"}
	row, refresh, err := gormsession.NewBrowser(open, 30*time.Minute).Create(ctx, 42, 24*time.Hour, client)
	if err != nil {
		return err
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	signer, err := session.NewAccessTokens(key[:])
	if err != nil {
		return err
	}
	access, err := signer.Sign(session.Access{AccountID: 42, SessionID: row.ID, ExpiresAt: time.Now().Add(time.Minute)})
	if err != nil {
		return err
	}
	// example:protected
	browser := authgorm.NewBrowserAuthentication(open, authgorm.DefaultBrowserAccounts(db), signer, authgorm.BrowserPolicy{AccessTTL: time.Minute, SessionTTL: 24 * time.Hour, IdleTTL: 30 * time.Minute})
	verified, err := browser.Authenticate(ctx, access, refresh.Encode(), client)
	if err != nil {
		return err
	}
	principal, _ := auth.FromContext(verified.Context(ctx))
	fmt.Println("Signed in as account", principal.AccountID)
	// Signed in as account 42
	// example:middleware
	protect := authweb.Protect(authweb.Cookies{}, browser.Authenticate, directClient)
	mux := http.NewServeMux()
	mux.Handle("GET /me", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		profile, _ := authweb.ProfileFromContext[authgorm.BrowserProfile](r.Context())
		fmt.Fprintln(w, profile.DisplayName)
	})))
	// example:end
	request := httptest.NewRequest(http.MethodGet, "https://app.example.test/me", nil)
	request.AddCookie(&http.Cookie{Name: "auth_access", Value: access})
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		return fmt.Errorf("profile returned HTTP %d", response.Code)
	}
	fmt.Print("Profile response: ", response.Body.String())
	// Profile response: Alice
	rotated, err := browser.Refresh(ctx, refresh.Encode(), client)
	if err != nil {
		return err
	}
	fmt.Println("Refresh credential changed:", rotated.Tokens.RefreshToken != refresh.Encode())
	// Refresh credential changed: true
	if err := gormsession.New(open, 0).Revoke(ctx, 42, row.ID); err != nil {
		return err
	}
	_, err = browser.Authenticate(ctx, rotated.Tokens.AccessToken, rotated.Tokens.RefreshToken, client)
	fmt.Println("Session revoked:", errors.Is(err, authgorm.ErrBrowserUnauthorized))
	// Session revoked: true
	return nil
}

// directClient identifies the peer for an App that accepts connections directly.
func directClient(r *http.Request) session.Client {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	return session.Client{UserAgent: r.UserAgent(), IPAddress: ip}
}

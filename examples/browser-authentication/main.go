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

// run enrolls a local account, signs it in, and uses its cookies on a protected route.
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
	if err := db.Exec(schema).Error; err != nil {
		return err
	}
	if err := db.AutoMigrate(&exampleSession{}); err != nil {
		return err
	}
	ctx := context.Background()
	open := func() (*gorm.DB, error) { return db, nil }
	enrollment := authgorm.NewEnrollment(open, auth.PasswordPolicy{MinLength: 12})
	credentials := auth.LocalCredentials{
		Username: "alice", DisplayName: "Alice", Email: "alice@example.test",
		Password: "example-only password", Active: true,
	}
	if _, err := enrollment.CreateLocal(ctx, credentials, authgorm.CreateAccount); err != nil {
		return err
	}
	client := session.Client{UserAgent: "Example browser", IPAddress: "192.0.2.1"}
	const idle = 30 * time.Minute
	// example:login
	login := authgorm.NewLocalAuthentication(open, authgorm.DefaultLocalAccounts, auth.LoginPolicy{}).
		WithBrowserSessions(idle)
	result, err := login.Authenticate(ctx, auth.LoginInput{
		Login: "alice@example.test", Password: "example-only password",
		UserAgent: client.UserAgent, IPAddress: client.IPAddress,
	})
	if err != nil {
		return err
	}
	fmt.Println("Signed in as", result.Username)
	// Signed in as alice
	// example:after-login
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	signer, err := session.NewAccessTokens(key[:])
	if err != nil {
		return err
	}
	const accessTTL = 15 * time.Minute
	expires := time.Now().Add(accessTTL)
	access, err := signer.Sign(session.Access{
		AccountID: result.AccountID, SessionID: result.Refresh.SessionID(), ExpiresAt: expires,
	})
	if err != nil {
		return err
	}
	refresh := result.Refresh.Encode()
	cookies := authweb.Cookies{}
	signIn := httptest.NewRecorder()
	cookies.Write(signIn, authweb.SessionTokens{
		AccessToken: access, AccessExpiresAt: expires,
		RefreshToken: refresh, RefreshExpiresAt: result.ExpiresAt,
	})
	// example:protected
	browser := authgorm.NewBrowserAuthentication(open, authgorm.DefaultBrowserAccounts(db), signer,
		authgorm.BrowserPolicy{AccessTTL: accessTTL, SessionTTL: 24 * time.Hour, IdleTTL: idle})
	verified, err := browser.Authenticate(ctx, access, refresh, client)
	if err != nil {
		return err
	}
	principal, _ := auth.FromContext(verified.Context(ctx))
	fmt.Println("Verified account", principal.AccountID)
	// Verified account 1
	// example:middleware
	protect := authweb.Protect(cookies, browser.Authenticate, directClient)
	mux := http.NewServeMux()
	mux.Handle("GET /me", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		profile, _ := authweb.ProfileFromContext[authgorm.BrowserProfile](r.Context())
		fmt.Fprintln(w, profile.DisplayName)
	})))
	// example:end
	request := httptest.NewRequest(http.MethodGet, "https://app.example.test/me", nil)
	request.Header.Set("User-Agent", client.UserAgent)
	for _, cookie := range signIn.Result().Cookies() {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		return fmt.Errorf("profile returned HTTP %d", response.Code)
	}
	fmt.Print("Profile response: ", response.Body.String())
	// Profile response: Alice
	rotated, err := browser.Refresh(ctx, refresh, client)
	if err != nil {
		return err
	}
	fmt.Println("Refresh credential changed:", rotated.Tokens.RefreshToken != refresh)
	// Refresh credential changed: true
	if err := gormsession.New(open, 0).Revoke(ctx, result.AccountID, result.Refresh.SessionID()); err != nil {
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

// schema contains the Project-owned tables used by this disposable SQLite example.
const schema = `CREATE TABLE users (
	id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE, display_name TEXT,
	password_hash TEXT, active BOOLEAN, failed_login_attempts INTEGER NOT NULL DEFAULT 0,
	locked_until DATETIME, last_login_at DATETIME, last_seen_at DATETIME,
	created_at DATETIME, updated_at DATETIME
);
CREATE TABLE auth_login_attempts (
	id INTEGER PRIMARY KEY, scope TEXT NOT NULL, identifier TEXT NOT NULL, ip_address TEXT NOT NULL,
	failed_attempts INTEGER NOT NULL DEFAULT 0, first_failed_at DATETIME, last_failed_at DATETIME,
	blocked_until DATETIME, created_at DATETIME, updated_at DATETIME,
	UNIQUE(scope, identifier, ip_address)
);`

// Package main links and signs in an in-process fake provider using real SQLite.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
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

// main runs provider linking and sign-in without external accounts or network requests.
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

// run starts with an account whose credentials the application has already verified.
func run() error {
	ctx := context.Background()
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
	if err := db.AutoMigrate(&exampleSession{}, &authgorm.OAuthIdentity{}); err != nil {
		return err
	}
	open := func() (*gorm.DB, error) { return db, nil }
	sessions := gormsession.New(open, 30*time.Minute)
	row, refresh, err := sessions.Create(ctx, 42, time.Hour, gormsession.Client{})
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
	access, err := signer.Sign(session.Access{AccountID: row.UserID, SessionID: row.ID, ExpiresAt: time.Now().Add(15 * time.Minute)})
	if err != nil {
		return err
	}
	active, err := sessions.Authenticate(ctx, signer, access)
	if err != nil {
		return err
	}
	principal := auth.Principal{AccountID: active.UserID, SessionID: active.ID}
	provider := &fakeProvider{}
	flows, err := authgorm.NewOAuth(open, authgorm.DefaultOAuthAccounts, authgorm.OAuthOptions{
		AppID: "account-app", AllowSignup: false,
		CallbackURI: func(provider string) string {
			return "https://app.example.test/auth/" + provider + "/callback"
		},
	})
	if err != nil {
		return err
	}
	flows = flows.WithBrowserSessions(30 * time.Minute)
	// The principal comes from the authenticated session, never browser-supplied account IDs.
	// example:provider
	start, err := flows.Begin(ctx, provider, authgorm.OAuthStartInput{
		Link: &principal, RedirectTo: "/account/connections",
	})
	if err != nil {
		return err
	}
	// example:after-begin
	cookies := authweb.Cookies{}
	callback, binding, err := provider.roundTrip(start)
	if err != nil {
		return err
	}
	// Authenticate the existing session again when handling the provider callback.
	active, err = sessions.Authenticate(ctx, signer, access)
	if err != nil {
		return err
	}
	// example:callback
	result, err := flows.Complete(ctx, provider, authgorm.OAuthCompleteInput{
		State: callback.URL.Query().Get("state"), Code: callback.URL.Query().Get("code"),
		BrowserBinding: binding.Value,
		Principal:      auth.Principal{AccountID: active.UserID, SessionID: active.ID},
	})
	if err != nil {
		return err
	}
	// example:end
	response := httptest.NewRecorder()
	http.SetCookie(response, cookies.Cookie(binding.Name, "", time.Unix(0, 0)))
	http.Redirect(response, callback, result.RedirectTo, http.StatusSeeOther)
	fmt.Println("Linked existing account:", result.Linked && result.AccountID == principal.AccountID)
	// Linked existing account: true
	fmt.Println("Provider identity:", result.Identity.Provider+"/"+result.Identity.ProviderSubject)
	// Provider identity: offline/alice-subject
	fmt.Println("New session issued:", result.Login.Refresh.Encode() != "")
	// New session issued: false
	fmt.Println("Return to:", response.Header().Get("Location"))
	// Return to: /account/connections
	current, err := sessions.Authenticate(ctx, signer, access)
	if err != nil {
		return err
	}
	fmt.Println("Original session preserved:", current.ID == row.ID && current.RefreshTokenHash == refresh.Digest())
	// Original session preserved: true

	// A later sign-in has no link principal and can use the existing subject with signup closed.
	start, err = flows.Begin(ctx, provider, authgorm.OAuthStartInput{RedirectTo: "/me"})
	if err != nil {
		return err
	}
	callback, binding, err = provider.roundTrip(start)
	if err != nil {
		return err
	}
	signedIn, err := flows.Complete(ctx, provider, authgorm.OAuthCompleteInput{
		State: callback.URL.Query().Get("state"), Code: callback.URL.Query().Get("code"),
		BrowserBinding: binding.Value,
	})
	if err != nil {
		return err
	}
	expires := time.Now().Add(15 * time.Minute)
	access, err = signer.Sign(session.Access{
		AccountID: signedIn.Login.AccountID, SessionID: signedIn.Login.Refresh.SessionID(), ExpiresAt: expires,
	})
	if err != nil {
		return err
	}
	response = httptest.NewRecorder()
	cookies.Write(response, authweb.SessionTokens{
		AccessToken: access, AccessExpiresAt: expires,
		RefreshToken: signedIn.Login.Refresh.Encode(), RefreshExpiresAt: signedIn.Login.ExpiresAt,
	})
	http.SetCookie(response, cookies.Cookie(binding.Name, "", time.Unix(0, 0)))
	http.Redirect(response, callback, signedIn.RedirectTo, http.StatusSeeOther)
	if signedIn.Created || signedIn.Linked || signedIn.AccountID != principal.AccountID || signedIn.Login.Refresh.SessionID() == row.ID {
		return errors.New("provider sign-in did not create a new session for the existing account")
	}
	fmt.Println("Signed in with signup closed:", signedIn.Login.AccountID == principal.AccountID)
	// Signed in with signup closed: true
	browser := authgorm.NewBrowserAuthentication(open, authgorm.DefaultBrowserAccounts(db), signer,
		authgorm.BrowserPolicy{AccessTTL: 15 * time.Minute, SessionTTL: time.Hour, IdleTTL: 30 * time.Minute})
	protect := authweb.Protect(cookies, browser.Authenticate, func(r *http.Request) session.Client {
		return session.Client{UserAgent: r.UserAgent()}
	})
	me := protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		profile, _ := authweb.ProfileFromContext[authgorm.BrowserProfile](r.Context())
		fmt.Fprintln(w, profile.Username)
	}))
	request := httptest.NewRequest(http.MethodGet, "https://app.example.test/me", nil)
	for _, cookie := range response.Result().Cookies() {
		request.AddCookie(cookie)
	}
	protected := httptest.NewRecorder()
	me.ServeHTTP(protected, request)
	if protected.Code != http.StatusOK {
		return fmt.Errorf("protected read returned HTTP %d", protected.Code)
	}
	fmt.Print("Protected profile: ", protected.Body.String())
	// Protected profile: alice
	return nil
}

// exampleSession owns the optional browser metadata used by the protected route.
type exampleSession struct {
	Record                    gormsession.Record `gorm:"embedded"`
	BrowserRefreshExpiresAt   *time.Time
	BrowserRefreshTokenHash   string
	PreviousRefreshTokenHash  string
	PreviousRefreshValidUntil *time.Time
	PreviousRefreshUserAgent  string
	PreviousRefreshIPAddress  string
}

// TableName aligns the application's schema with the session store.
func (exampleSession) TableName() string { return "auth_sessions" }

// schema owns the disposable application's account and browser-bound OAuth state tables.
const schema = `CREATE TABLE users (
	id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE, password_hash TEXT,
	active BOOLEAN, email_verified_at DATETIME, display_name TEXT, last_login_at DATETIME,
	last_seen_at DATETIME, updated_at DATETIME
);
INSERT INTO users (id, username, email, active) VALUES (42, 'alice', 'alice@app.example.test', true);
CREATE TABLE auth_oauth_states (
	id INTEGER PRIMARY KEY, provider TEXT, state TEXT UNIQUE, code_verifier TEXT, nonce TEXT,
	link_user_id INTEGER, link_session_id TEXT, browser_binding_hash TEXT, app_id TEXT,
	callback_uri TEXT, redirect_to TEXT, expires_at DATETIME, used_at DATETIME,
	created_at DATETIME, updated_at DATETIME
);`

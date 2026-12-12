// Package main signs a user in and protects a net/http profile route.
package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/authweb"
	"github.com/goforj/auth/examples/internal/demo"
	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
)

// main runs the complete browser boundary against an isolated application-owned database.
func main() { demo.Run(run, demo.Accounts) }

// run enrolls a local account, signs it in, and uses its cookies on a protected route.
func run(ctx context.Context, db *gorm.DB) error {
	mux, err := browserRoutes(ctx, db)
	if err != nil {
		return err
	}
	return tryLogin(mux)
}

// browserRoutes builds the cookie routes shared by the example and the API key test.
func browserRoutes(ctx context.Context, db *gorm.DB) (*http.ServeMux, error) {
	open := func() (*gorm.DB, error) { return db, nil }
	enrollment := authgorm.NewEnrollment(open, auth.PasswordPolicy{MinLength: 12})
	credentials := auth.LocalCredentials{
		Username: "alice", DisplayName: "Alice", Email: "alice@example.test",
		Password: "example-only password", Active: true,
	}
	if _, err := enrollment.CreateLocal(ctx, credentials, authgorm.CreateAccount); err != nil {
		return nil, err
	}
	const idle = 30 * time.Minute
	const accessTTL = 15 * time.Minute
	signer, err := demo.Signer()
	if err != nil {
		return nil, err
	}
	login := authgorm.NewLocalAuthentication(open, authgorm.DefaultLocalAccounts, auth.LoginPolicy{}).
		WithBrowserSessions(idle)
	authenticate := login.BrowserLogin(signer, accessTTL)
	// example:browser-service
	policy := authgorm.BrowserPolicy{AccessTTL: accessTTL, SessionTTL: 24 * time.Hour, IdleTTL: idle}
	browser := authgorm.NewBrowserAuthentication(open, authgorm.DefaultBrowserAccounts(db), signer, policy)
	// example:end-browser-service
	sessions := gormsession.New(open, idle)

	cookies := authweb.Cookies{}
	mux := http.NewServeMux()
	// example:http-routes
	protect := authweb.Protect(cookies, browser.Authenticate, directClient)
	mux.Handle("POST /login", authweb.LoginHandler(cookies, authenticate, directClient))
	mux.Handle("GET /me", protect(http.HandlerFunc(showProfile)))
	mux.Handle("POST /refresh", authweb.RefreshHandler(cookies, browser.Refresh, directClient))
	mux.Handle("POST /logout", protect(authweb.LogoutHandler(cookies, sessions.Revoke)))
	// example:end-http-routes
	mux.Handle("GET /account", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, _ := auth.FromContext(r.Context())
		showAccount(w, principal.AccountID)
	})))
	return mux, nil
}

// showProfile renders the public account view populated by Protect.
// example:protected
func showProfile(w http.ResponseWriter, r *http.Request) {
	profile, _ := authweb.ProfileFromContext[authgorm.BrowserProfile](r.Context())
	fmt.Fprintln(w, profile.DisplayName)
}

// example:end-protected

// directClient identifies the peer for an App that accepts connections directly.
func directClient(r *http.Request) session.Client {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	return session.Client{UserAgent: r.UserAgent(), IPAddress: ip}
}

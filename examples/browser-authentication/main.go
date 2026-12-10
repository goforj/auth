// Package main signs a user in and protects a net/http profile route.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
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
	open := func() (*gorm.DB, error) { return db, nil }
	enrollment := authgorm.NewEnrollment(open, auth.PasswordPolicy{MinLength: 12})
	credentials := auth.LocalCredentials{
		Username: "alice", DisplayName: "Alice", Email: "alice@example.test",
		Password: "example-only password", Active: true,
	}
	if _, err := enrollment.CreateLocal(ctx, credentials, authgorm.CreateAccount); err != nil {
		return err
	}
	const idle = 30 * time.Minute
	const accessTTL = 15 * time.Minute
	signer, err := demo.Signer()
	if err != nil {
		return err
	}
	cookies := authweb.Cookies{}
	mux := http.NewServeMux()
	login := authgorm.NewLocalAuthentication(open, authgorm.DefaultLocalAccounts, auth.LoginPolicy{}).
		WithBrowserSessions(idle)
	authenticate := func(ctx context.Context, input auth.LoginInput) (string, authweb.SessionTokens, error) {
		result, err := login.Authenticate(ctx, input)
		if err != nil {
			return "", authweb.SessionTokens{}, err
		}
		tokens, err := demo.Tokens(signer, result, accessTTL)
		return result.Username, tokens, err
	}
	// example:http-login
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		client := directClient(r)
		err := authweb.Login(authweb.JSON(w, r), auth.GrantClient(client), authenticate,
			func(pair authweb.SessionTokens) { cookies.Write(w, pair) },
			func() { cookies.Clear(w) })
		if err != nil {
			log.Print("could not write login response")
		}
	})
	// example:end-http-login
	// example:protected
	policy := authgorm.BrowserPolicy{AccessTTL: accessTTL, SessionTTL: 24 * time.Hour, IdleTTL: idle}
	browser := authgorm.NewBrowserAuthentication(open, authgorm.DefaultBrowserAccounts(db), signer, policy)
	protect := authweb.Protect(cookies, browser.Authenticate, directClient)
	me := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		profile, _ := authweb.ProfileFromContext[authgorm.BrowserProfile](r.Context())
		fmt.Fprintln(w, profile.DisplayName)
	})
	mux.Handle("GET /me", protect(me))
	// example:end-protected
	mux.HandleFunc("POST /refresh", func(w http.ResponseWriter, r *http.Request) {
		// example:refresh
		_, refresh := cookies.Read(r)
		result, err := browser.Refresh(r.Context(), refresh, directClient(r))
		if errors.Is(err, auth.ErrBrowserUnauthorized) {
			http.Error(w, "sign in again", http.StatusUnauthorized)
			return
		}
		if err != nil {
			http.Error(w, "refresh unavailable", http.StatusInternalServerError)
			return
		}
		cookies.Write(w, *result.IssuedTokens())
		w.WriteHeader(http.StatusNoContent)
		// example:end-refresh
	})
	sessions := gormsession.New(open, idle)
	// example:logout
	logout := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, _ := auth.FromContext(r.Context())
		if err := sessions.Revoke(r.Context(), principal.AccountID, principal.SessionID); err != nil {
			http.Error(w, "logout unavailable", http.StatusInternalServerError)
			return
		}
		cookies.Clear(w)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("POST /logout", protect(logout))
	// example:end-logout
	return tryLogin(mux)
}

// directClient identifies the peer for an App that accepts connections directly.
func directClient(r *http.Request) session.Client {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	return session.Client{UserAgent: r.UserAgent(), IPAddress: ip}
}

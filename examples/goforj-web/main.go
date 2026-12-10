// Package main signs in a local account through a GoForj web route.
package main

import (
	"context"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/authweb"
	"github.com/goforj/auth/examples/internal/demo"
	"github.com/goforj/web"
	"github.com/goforj/web/adapter/echoweb"
	"github.com/labstack/echo/v5"
	"gorm.io/gorm"
)

// main gives the example its own account and session tables.
func main() { demo.Run(run, demo.Accounts) }

// run serves the login route with the same cookie and password policies on every request.
func run(ctx context.Context, db *gorm.DB) error {
	open := func() (*gorm.DB, error) { return db, nil }
	enroll := authgorm.NewEnrollment(open, auth.PasswordPolicy{MinLength: 12})
	_, err := enroll.CreateLocal(ctx, auth.LocalCredentials{
		Username: "alice", Email: "alice@example.test", Password: "example-only password", Active: true,
	}, authgorm.CreateAccount)
	if err != nil {
		return err
	}

	signer, err := demo.Signer()
	if err != nil {
		return err
	}
	login := authgorm.NewLocalAuthentication(open, authgorm.DefaultLocalAccounts, auth.LoginPolicy{}).
		WithBrowserSessions(30 * time.Minute)
	authenticate := func(ctx context.Context, input auth.LoginInput) (string, authweb.SessionTokens, error) {
		account, err := login.Authenticate(ctx, input)
		if err != nil {
			return "", authweb.SessionTokens{}, err
		}
		tokens, err := demo.Tokens(signer, account, 15*time.Minute)
		return account.Username, tokens, err
	}

	server := echoweb.New()
	// This server accepts direct connections, so only the socket peer identifies the client.
	server.Echo().IPExtractor = echo.ExtractIPDirect()
	router := server.Router()
	cookies := authweb.Cookies{}
	// example:web-login
	router.POST("/login", func(c web.Context) error {
		client := auth.GrantClient{UserAgent: c.Header("User-Agent"), IPAddress: c.RealIP()}
		w := c.ResponseWriter()
		return authweb.Login(c, client, authenticate,
			func(tokens authweb.SessionTokens) { cookies.Write(w, tokens) },
			func() { cookies.Clear(w) },
		)
	})
	// example:end-web-login
	return tryLogin(server)
}

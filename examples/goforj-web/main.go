// Package main signs in a local account through a GoForj web route.
package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authweb"
	"github.com/goforj/auth/session"
	"github.com/goforj/web"
	"github.com/goforj/web/adapter/echoweb"
	"github.com/labstack/echo/v5"
)

// main gives the example its own account and session tables.
func main() {
	if err := start(); err != nil {
		log.Fatal(err)
	}
}

// routes accepts any browser store so the App can choose its own persistence.
func routes(store auth.BrowserStore, signer auth.AccessCredentials) http.Handler {
	server := directServer()
	router := server.Router()
	cookies := authweb.Cookies{}
	// example:web-login
	browser := auth.NewBrowser(store, signer).WithIdleTimeout(30 * time.Minute)
	router.POST("/login", func(c web.Context) error {
		client := auth.GrantClient{UserAgent: c.Header("User-Agent"), IPAddress: c.RealIP()}
		return authweb.LoginWithCookies(c, cookies, client, browser.Login)
	})
	// example:end-web-login
	protect := authweb.Protect(cookies, browser.Authenticate, directClient)
	router.POST("/refresh", route(authweb.RefreshHandler(cookies, browser.Refresh, directClient)))
	router.GET("/me", route(protect(http.HandlerFunc(profile))))
	router.POST("/logout", route(protect(authweb.LogoutHandler(cookies, browser.Revoke))))
	return server
}

// route mounts an HTTP handler on the GoForj web router.
func route(handler http.Handler) web.Handler {
	return func(c web.Context) error {
		handler.ServeHTTP(c.ResponseWriter(), c.Request())
		return nil
	}
}

// profile exposes only the username from the verified profile.
func profile(w http.ResponseWriter, r *http.Request) {
	username, _ := authweb.ProfileFromContext[string](r.Context())
	fmt.Fprint(w, username)
}

// directServer trusts the socket peer because this example accepts direct connections.
func directServer() *echoweb.Adapter {
	server := echoweb.New()
	server.Echo().IPExtractor = echo.ExtractIPDirect()
	return server
}

// directClient uses the same direct connection policy as the login route.
func directClient(r *http.Request) session.Client {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	return session.Client{UserAgent: r.UserAgent(), IPAddress: ip}
}

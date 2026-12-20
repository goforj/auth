// Package app wires the mock Project's native authentication routes.
package app

import (
	"net"
	"net/http"

	"github.com/goforj/auth/authorm"
	"github.com/goforj/auth/authweb"
	"github.com/goforj/auth/session"
)

// Routes uses loopback cookies for the disposable browser test.
func Routes(browser *authorm.Browser) http.Handler {
	cookies := authweb.Cookies{AllowHTTP: true}
	protect := authweb.Protect(cookies, browser.Authenticate, client)
	mux := http.NewServeMux()
	mux.Handle("POST /login", authweb.LoginHandler(cookies, browser.Login, client))
	mux.Handle("POST /refresh", authweb.RefreshHandler(cookies, browser.Refresh, client))
	mux.Handle("POST /logout", protect(authweb.LogoutHandler(cookies, browser.Revoke)))
	mux.Handle("GET /me", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	return mux
}

// client takes the direct peer address instead of trusting forwarding headers.
func client(r *http.Request) session.Client {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	return session.Client{IPAddress: ip, UserAgent: r.UserAgent()}
}

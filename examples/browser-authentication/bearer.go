package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/goforj/auth/authweb"
)

// showAccount needs an account ID regardless of how the caller authenticated.
func showAccount(w http.ResponseWriter, accountID int64) {
	fmt.Fprintln(w, "Account", accountID)
}

// withBearer accepts bearer credentials only on GET /account. The Project verifier
// returns zero for a rejected credential and an error if it cannot check eligibility.
func withBearer(browser http.Handler, cookies authweb.Cookies, verify func(context.Context, string) (int64, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers := r.Header.Values("Authorization")
		if len(headers) == 0 {
			browser.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		access, refresh := cookies.Read(r)
		if len(headers) != 1 || access != "" || refresh != "" || r.Method != http.MethodGet || r.URL.Path != "/account" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		scheme, key, ok := strings.Cut(headers[0], " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || key == "" || strings.ContainsAny(key, " ,\t") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		id, err := verify(r.Context(), key)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if id <= 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		showAccount(w, id)
	})
}

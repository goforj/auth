// Package main exercises a handler with and without a verified principal.
package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authtest"
)

// main uses a single request to check both paths without a session store.
func main() {
	// example:acting-as
	req := httptest.NewRequest(http.MethodGet, "/me", nil)
	guest := httptest.NewRecorder()
	profile(guest, req)
	fmt.Println(guest.Code)
	// 401

	member := httptest.NewRecorder()
	profile(member, authtest.ActingAs(req, 42))
	fmt.Println(member.Code, member.Body.String())
	// 200 Account 42
	// example:end-acting-as
}

// profile reads the principal normally installed by authentication middleware.
func profile(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.FromContext(r.Context())
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	fmt.Fprint(w, "Account ", principal.AccountID)
}

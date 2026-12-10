package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
)

// tryLogin uses the issued cookies on the protected route and retries them after logout.
func tryLogin(mux *http.ServeMux) error {
	if _, err := visit(mux, "GET", "/me", "", nil, http.StatusUnauthorized); err != nil {
		return err
	}
	payload := `{"login":"alice@example.test","password":"example-only password"}`
	signedIn, err := visit(mux, "POST", "/login", payload, nil, http.StatusOK)
	if err != nil {
		return err
	}
	issued := signedIn.Result().Cookies()
	me, err := visit(mux, "GET", "/me", "", issued, http.StatusOK)
	if err != nil {
		return err
	}
	fmt.Print("Profile: ", me.Body.String())
	// Profile: Alice
	renewed, err := visit(mux, "POST", "/refresh", "", issued, http.StatusNoContent)
	if err != nil {
		return err
	}
	if _, err := visit(mux, "POST", "/logout", "", renewed.Result().Cookies(), http.StatusNoContent); err != nil {
		return err
	}
	// Resend the original cookies to verify that the stored session was revoked.
	_, err = visit(mux, "GET", "/me", "", issued, http.StatusUnauthorized)
	return err
}

// visit dispatches an HTTPS request through the same mux a deployed server would use.
func visit(mux *http.ServeMux, method, path, body string, credentials []*http.Cookie, expected int) (*httptest.ResponseRecorder, error) {
	r := httptest.NewRequest(method, "https://app.example.test"+path, strings.NewReader(body))
	r.Header.Set("User-Agent", "Example browser")
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, cookie := range credentials {
		r.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, r)
	if response.Code != expected {
		return nil, fmt.Errorf("%s %s: got %d, want %d", method, path, response.Code, expected)
	}
	fmt.Println(method, path, response.Code)
	return response, nil
}

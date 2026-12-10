package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/goforj/auth/authweb"
)

// tryLogin sends both requests through the mounted route and checks the issued cookies.
func tryLogin(server http.Handler) error {
	send := func(password string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"login":"alice@example.test","password":%q}`, password)
		req := httptest.NewRequest(http.MethodPost, "https://app.example.test/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		return rec
	}
	denied := send("wrong password")
	fmt.Println("Incorrect password:", denied.Code)
	// Incorrect password: 401

	login := send("example-only password")
	var reply struct{ User string }
	if err := json.NewDecoder(login.Body).Decode(&reply); err != nil {
		return err
	}
	fmt.Println("Signed in:", login.Code, reply.User)
	// Signed in: 200 alice

	next := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
	for _, cookie := range login.Result().Cookies() {
		next.AddCookie(cookie)
	}
	access, refresh := (authweb.Cookies{}).Read(next)
	if access == "" || refresh == "" {
		return fmt.Errorf("login did not issue both session cookies")
	}
	return nil
}

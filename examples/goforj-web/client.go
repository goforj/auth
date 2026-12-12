package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
)

// tryLogin uses a real HTTPS connection and lets the cookie jar enforce the server's cookie policy.
func tryLogin(handler http.Handler) error {
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	client := server.Client()
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	client.Jar = jar
	base, err := url.Parse(server.URL)
	if err != nil {
		return err
	}
	send := func(path, body string, want int) (string, error) {
		method := http.MethodPost
		if path == "/me" {
			method = http.MethodGet
		}
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		response, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer response.Body.Close()
		if response.StatusCode != want {
			return "", fmt.Errorf("%s returned %d, want %d", path, response.StatusCode, want)
		}
		data, err := io.ReadAll(response.Body)
		return string(data), err
	}

	if _, err := send("/login", `{"login":"alice@example.test","password":"wrong"}`, http.StatusUnauthorized); err != nil {
		return err
	}
	fmt.Println("Incorrect password:", http.StatusUnauthorized)
	// Incorrect password: 401

	body, err := send("/login", `{"login":"alice@example.test","password":"example-only password"}`, http.StatusOK)
	if err != nil {
		return err
	}
	var reply struct{ User string }
	if err := json.Unmarshal([]byte(body), &reply); err != nil {
		return err
	}
	fmt.Println("Signed in:", http.StatusOK, reply.User)
	// Signed in: 200 alice

	if _, err := send("/refresh", "", http.StatusNoContent); err != nil {
		return err
	}
	fmt.Println("Refreshed:", http.StatusNoContent)
	// Refreshed: 204

	issued := jar.Cookies(base)
	if len(issued) != 2 {
		return fmt.Errorf("expected access and refresh cookies")
	}
	me, err := send("/me", "", http.StatusOK)
	if err != nil {
		return err
	}
	fmt.Println("Profile:", http.StatusOK, me)
	// Profile: 200 alice

	if _, err := send("/logout", "", http.StatusNoContent); err != nil {
		return err
	}
	if len(jar.Cookies(base)) != 0 {
		return fmt.Errorf("logout did not clear both cookies")
	}
	fmt.Println("Signed out:", http.StatusNoContent)
	// Signed out: 204

	jar.SetCookies(base, issued)
	if _, err := send("/me", "", http.StatusUnauthorized); err != nil {
		return err
	}
	fmt.Println("Old cookies:", http.StatusUnauthorized)
	// Old cookies: 401
	return nil
}

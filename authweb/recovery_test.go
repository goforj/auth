package authweb_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authweb"
)

// request exercises the public net/http adapter and verifies the complete JSON response.
func request(t *testing.T, contentType, payload string, status int, want map[string]any, endpoint func(authweb.Exchange) error) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(payload))
	r.Header.Set("Content-Type", contentType)
	w := httptest.NewRecorder()
	if err := endpoint(authweb.JSON(w, r)); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w.Code != status || !reflect.DeepEqual(got, want) || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("response = %d %v %v", w.Code, got, w.Header())
	}
}

// denial describes the established public error envelope.
func denial(message string) map[string]any { return map[string]any{"ok": false, "error": message} }

// TestRequestResetUniformity keeps operational errors and private delivery results out of browser responses.
func TestRequestResetUniformity(t *testing.T) {
	client := auth.GrantClient{UserAgent: "test", IPAddress: "127.0.0.1"}
	for _, test := range []struct {
		name    string
		outcome auth.GrantRequestResult
		err     error
		body    map[string]any
	}{
		{"unknown", auth.GrantRequestResult{}, nil, map[string]any{"ok": true}},
		{"delivery", auth.GrantRequestResult{DeliveryError: errors.New("private mail details")}, nil, map[string]any{"ok": true}},
		{"storage", auth.GrantRequestResult{Token: "sensitive"}, errors.New("private storage details"), map[string]any{"ok": true}},
		{"local", auth.GrantRequestResult{Token: "local-token"}, nil, map[string]any{"ok": true, "reset_token": "local-token"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request(t, "application/json; charset=utf-8", `{"login":" lee "}`, 200, test.body, func(r authweb.Exchange) error {
				return authweb.RequestPasswordReset(r, client, func(ctx context.Context, login string, got auth.GrantClient) (auth.GrantRequestResult, error) {
					if ctx != r.Context() || login != "lee" || got != client {
						t.Fatal("lost request context, normalized login, or trusted client details")
					}
					return test.outcome, test.err
				})
			})
		})
	}
}

// TestRecoveryInputs exercises each validation boundary before the service can be called.
func TestRecoveryInputs(t *testing.T) {
	resetRequest := func(r authweb.Exchange) error { return authweb.RequestPasswordReset(r, auth.GrantClient{}, nil) }
	reset := func(r authweb.Exchange) error { return authweb.ConfirmPasswordReset(r, nil, nil) }
	verify := func(r authweb.Exchange) error { return authweb.ConfirmEmail[string](r, nil) }
	for _, test := range []struct {
		endpoint             func(authweb.Exchange) error
		media, body, message string
	}{
		{resetRequest, "text/plain", "{}", "invalid payload"},
		{resetRequest, "application/json", "!", "invalid payload"},
		{resetRequest, "application/json", "{}{}", "invalid payload"},
		{resetRequest, "application/json", `{"login":"` + strings.Repeat("a", 1<<20) + `"}`, "invalid payload"},
		{resetRequest, "application/json", "{}", "login is required"},
		{reset, "application/json", "!", "invalid payload"},
		{reset, "application/json", `{"token":"  ","new_password":"x"}`, "token and new_password are required"},
		{reset, "application/json", `{"token":"t"}`, "token and new_password are required"},
		{verify, "application/json", "!", "invalid payload"},
		{verify, "application/json", `{"token":" "}`, "token is required"},
	} {
		request(t, test.media, test.body, 400, denial(test.message), test.endpoint)
	}
}

// TestResetOutcomes ensures only a committed reset clears cookies and only safe error text reaches the browser.
func TestResetOutcomes(t *testing.T) {
	weak := auth.PasswordPolicy{MinLength: 8}.Validate("short")
	for _, test := range []struct {
		err    error
		status int
		body   map[string]any
	}{
		{fmt.Errorf("private lookup: %w", auth.ErrInvalidGrant), 401, denial("invalid password reset token")},
		{fmt.Errorf("private account: %w", weak), 400, denial("password must be at least 8 characters")},
		{fmt.Errorf("private account: %w", auth.ErrWeakPassword), 400, denial("weak password")},
		{errors.New("private details"), 500, denial("account flow unavailable")},
		{nil, 200, map[string]any{"ok": true}},
	} {
		cleared := false
		request(t, "application/json", `{"token":"t","new_password":" pw "}`, test.status, test.body, func(r authweb.Exchange) error {
			return authweb.ConfirmPasswordReset(r, func(ctx context.Context, token, password string) error {
				if ctx != r.Context() || token != "t" || password != " pw " {
					t.Fatal("changed reset arguments")
				}
				return test.err
			}, func() { cleared = true })
		})
		if cleared != (test.err == nil) {
			t.Fatalf("clear cookies = %v after %v", cleared, test.err)
		}
	}
}

// TestVerificationProfile ensures only the Project's selected presentation reaches the browser.
func TestVerificationProfile(t *testing.T) {
	for _, test := range []struct {
		err    error
		status int
		body   map[string]any
	}{
		{fmt.Errorf("private lookup: %w", auth.ErrInvalidGrant), 401, denial("invalid email verification token")},
		{errors.New("private details"), 500, denial("account flow unavailable")},
		{nil, 200, map[string]any{"ok": true, "user": map[string]any{"display_name": "Lee"}}},
	} {
		request(t, "application/json", `{"token":"t"}`, test.status, test.body, func(r authweb.Exchange) error {
			return authweb.ConfirmEmail(r, func(ctx context.Context, token string) (map[string]string, error) {
				if ctx != r.Context() || token != "t" {
					t.Fatal("changed verification arguments")
				}
				return map[string]string{"display_name": "Lee"}, test.err
			})
		})
	}
}

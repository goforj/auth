// Package authweb serves authentication endpoints while applications own routing,
// request binding, public profile fields, and cookie policy.
package authweb

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/goforj/auth"
)

// Exchange is the part of an HTTP request needed by a JSON endpoint.
// GoForj web contexts implement it directly. Use JSON with a net/http handler.
type Exchange interface {
	Context() context.Context
	Bind(any) error
	JSON(int, any) error
}

// RequestPasswordReset accepts recovery requests uniformly. The issue operation
// returns a token only when trusted application policy allows development output.
// Use the application's trusted client address when constructing client.
func RequestPasswordReset(r Exchange, client auth.GrantClient, issue func(context.Context, string, auth.GrantClient) (auth.GrantRequestResult, error)) error {
	var payload struct {
		Login string `json:"login"`
	}
	if err := r.Bind(&payload); err != nil {
		return reject(r, http.StatusBadRequest, "invalid payload")
	}
	login := strings.TrimSpace(payload.Login)
	if login == "" {
		return reject(r, http.StatusBadRequest, "login is required")
	}
	outcome, err := issue(r.Context(), login, client)
	body := map[string]any{"ok": true}
	if err == nil && outcome.Token != "" {
		body["reset_token"] = outcome.Token
	}
	return r.JSON(http.StatusOK, body)
}

// ConfirmPasswordReset clears this browser's session cookies only after the reset
// operation has committed. A failed claim never changes the browser credentials.
func ConfirmPasswordReset(r Exchange, reset func(context.Context, string, string) error, clearCookies func()) error {
	var payload struct {
		Token       string `json:"token"`
		NewPassword string `json:"new_password"`
	}
	if err := r.Bind(&payload); err != nil {
		return reject(r, http.StatusBadRequest, "invalid payload")
	}
	if strings.TrimSpace(payload.Token) == "" || payload.NewPassword == "" {
		return reject(r, http.StatusBadRequest, "token and new_password are required")
	}
	if err := reset(r.Context(), payload.Token, payload.NewPassword); err != nil {
		if errors.Is(err, auth.ErrInvalidGrant) {
			return reject(r, http.StatusUnauthorized, "invalid password reset token")
		}
		if feedback := auth.PasswordFeedback(err); feedback != "" {
			return reject(r, http.StatusBadRequest, feedback)
		}
		return reject(r, http.StatusInternalServerError, "account flow unavailable")
	}
	clearCookies()
	return r.JSON(http.StatusOK, map[string]any{"ok": true})
}

// ConfirmEmail returns the public profile chosen by the application after a
// successful verification. The verify function should return a presentation
// type containing only fields intended for the browser.
func ConfirmEmail[Profile any](r Exchange, verify func(context.Context, string) (Profile, error)) error {
	var payload struct {
		Token string `json:"token"`
	}
	if err := r.Bind(&payload); err != nil {
		return reject(r, http.StatusBadRequest, "invalid payload")
	}
	if strings.TrimSpace(payload.Token) == "" {
		return reject(r, http.StatusBadRequest, "token is required")
	}
	profile, err := verify(r.Context(), payload.Token)
	switch {
	case errors.Is(err, auth.ErrInvalidGrant):
		return reject(r, http.StatusUnauthorized, "invalid email verification token")
	case err != nil:
		return reject(r, http.StatusInternalServerError, "account flow unavailable")
	}
	return r.JSON(http.StatusOK, map[string]any{"ok": true, "user": profile})
}

// reject keeps operational errors and storage details out of public payloads.
func reject(r Exchange, status int, message string) error {
	return r.JSON(status, map[string]any{"ok": false, "error": message})
}

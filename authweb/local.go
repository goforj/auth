package authweb

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/goforj/auth"
)

// RegistrationInput contains the public signup fields and trusted browser metadata.
// Credentials.Active is always true for this endpoint; the App still decides whether to admit the account.
type RegistrationInput struct {
	Credentials auth.LocalCredentials
	Remember    bool
	Client      auth.GrantClient
}

// Registration returns an App-selected public profile after its enrollment operation commits.
// Required verification suppresses session cookies. VerificationToken is optional development output.
type Registration[Profile any] struct {
	User                      Profile
	Tokens                    *SessionTokens
	RequiresEmailVerification bool
	VerificationToken         auth.VerificationToken
}

// Login authenticates typed credentials and returns only the profile chosen by the App.
// Invalid credentials clear this browser's cookies; lockout, throttling, and infrastructure failures preserve them.
func Login[Profile any](r Exchange, client auth.GrantClient, authenticate func(context.Context, auth.LoginInput) (Profile, SessionTokens, error), writeCookies func(SessionTokens), clearCookies func()) error {
	var payload struct {
		Login    string `json:"login"`
		Password string `json:"password"`
		Remember bool   `json:"remember"`
	}
	if err := r.Bind(&payload); err != nil {
		return reject(r, http.StatusBadRequest, "invalid payload")
	}
	identifier := strings.TrimSpace(payload.Login)
	if identifier == "" || payload.Password == "" {
		return reject(r, http.StatusBadRequest, "login and password are required")
	}
	profile, tokens, err := authenticate(r.Context(), auth.LoginInput{Login: identifier, Password: payload.Password, Remember: payload.Remember, UserAgent: client.UserAgent, IPAddress: client.IPAddress})
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		clearCookies()
		return reject(r, http.StatusUnauthorized, "invalid credentials")
	case errors.Is(err, auth.ErrRateLimited):
		return reject(r, http.StatusTooManyRequests, "rate limited")
	case errors.Is(err, auth.ErrAccountLocked):
		return reject(r, http.StatusLocked, "account locked")
	case err != nil:
		return reject(r, http.StatusInternalServerError, "authentication unavailable")
	}
	writeCookies(tokens)
	return r.JSON(http.StatusOK, map[string]any{"ok": true, "user": profile})
}

// Register keeps public signup binding and responses independent of the App's typed provisioning operation.
// The operation must enforce its admission policy and commit before returning a session or verification grant.
func Register[Profile any](r Exchange, client auth.GrantClient, register func(context.Context, RegistrationInput) (Registration[Profile], error), writeCookies func(SessionTokens)) error {
	var payload struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
		Password    string `json:"password"`
		Remember    bool   `json:"remember"`
	}
	if err := r.Bind(&payload); err != nil {
		return reject(r, http.StatusBadRequest, "invalid payload")
	}
	credentials := auth.LocalCredentials{Username: strings.TrimSpace(payload.Username), DisplayName: strings.TrimSpace(payload.DisplayName), Email: strings.TrimSpace(payload.Email), Password: payload.Password, Active: true}
	if credentials.DisplayName == "" || credentials.Email == "" || credentials.Password == "" {
		return reject(r, http.StatusBadRequest, "display_name, email, and password are required")
	}
	outcome, err := register(r.Context(), RegistrationInput{Credentials: credentials, Remember: payload.Remember, Client: client})
	switch {
	case errors.Is(err, auth.ErrSignupDisabled):
		return reject(r, http.StatusForbidden, "signup disabled")
	case errors.Is(err, auth.ErrUsernameTaken):
		return reject(r, http.StatusConflict, "username already in use")
	case errors.Is(err, auth.ErrEmailTaken):
		return reject(r, http.StatusConflict, "email already in use")
	case errors.Is(err, auth.ErrInvalidCredentials):
		return reject(r, http.StatusBadRequest, "display_name, email, and password are required")
	case errors.Is(err, auth.ErrRateLimited):
		return reject(r, http.StatusTooManyRequests, "rate limited")
	case errors.Is(err, auth.ErrAccountLocked):
		return reject(r, http.StatusLocked, "account locked")
	case err != nil:
		if feedback := auth.PasswordFeedback(err); feedback != "" {
			return reject(r, http.StatusBadRequest, feedback)
		}
		return reject(r, http.StatusInternalServerError, "account creation unavailable")
	}
	body := map[string]any{"ok": true, "user": outcome.User}
	if outcome.RequiresEmailVerification {
		body["requires_email_verification"] = true
		if token := outcome.VerificationToken.Encode(); token != "" {
			body["verification_token"] = token
		}
	} else if outcome.Tokens != nil {
		writeCookies(*outcome.Tokens)
	}
	return r.JSON(http.StatusOK, body)
}

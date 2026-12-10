package auth

import (
	"errors"
	"time"

	"github.com/goforj/auth/session"
)

// ErrInvalidCredentials covers missing, inactive, and incorrect local credentials alike.
var ErrInvalidCredentials = errors.New("invalid credentials")

// ErrAccountLocked indicates a temporary account-wide password lockout.
var ErrAccountLocked = errors.New("account locked")

// ErrRateLimited indicates a temporary block for one normalized login and IP pair.
var ErrRateLimited = errors.New("rate limited")

// ErrAccountNotFound lets account adapters distinguish missing accounts from storage failures.
var ErrAccountNotFound = errors.New("auth: account not found")

// LoginInput contains the transport-neutral fields needed to authenticate a local account.
type LoginInput struct {
	Login     string
	Password  string `json:"-"`
	Remember  bool
	UserAgent string
	IPAddress string
}

// LoginPolicy configures account lockout, login/IP throttling, and session lifetime.
// Nonpositive values use the existing GoForj defaults.
type LoginPolicy struct {
	LockoutAttempts   int
	LockoutDuration   time.Duration
	RateLimitAttempts int
	RateLimitDuration time.Duration
	SessionTTL        time.Duration
	RememberTTL       time.Duration
}

// Credential is an auth-only snapshot mapped from an application-owned account.
// It is storage input to authentication and must not be exposed as a public profile.
type Credential struct {
	ID                  int64
	Username            string
	PasswordHash        string `json:"-"`
	Active              bool
	FailedLoginAttempts int
	LockedUntil         *time.Time
}

// LoginResult identifies the committed session for the App's access signer and cookie adapter.
type LoginResult struct {
	AccountID int64
	Username  string
	Refresh   session.RefreshToken
	ExpiresAt time.Time
}

// String keeps secret fields out of ordinary diagnostics.
func (LoginInput) String() string { return "[redacted login credentials]" }

// GoString keeps secret fields out of Go-syntax diagnostics.
func (value LoginInput) GoString() string { return value.String() }

// String keeps secret fields out of ordinary diagnostics.
func (Credential) String() string { return "[redacted account credential]" }

// GoString keeps secret fields out of Go-syntax diagnostics.
func (value Credential) GoString() string { return value.String() }

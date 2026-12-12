// Package auth prepares credentials independently of application models and storage.
package auth

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

// ErrWeakPassword indicates that a password does not meet the configured policy.
var ErrWeakPassword = errors.New("weak password")

// PasswordPolicy specifies the same Unicode character rules used by existing GoForj accounts.
// A zero minimum and false requirements disable those checks; bcrypt still limits passwords to 72 bytes.
type PasswordPolicy struct {
	MinLength     int
	RequireUpper  bool
	RequireLower  bool
	RequireNumber bool
	RequireSymbol bool
}

// LocalCredentials contains application-approved account fields and the plaintext password to prepare.
type LocalCredentials struct {
	Username    string
	Email       string
	Password    string `json:"-"`
	DisplayName string
	Active      bool
}

// NewAccount contains prepared auth fields for an application-owned account insert.
// It intentionally carries no domain fields or plaintext password.
type NewAccount struct {
	Username     string
	Email        string
	PasswordHash string `json:"-"`
	DisplayName  string
	Active       bool
}

// PrepareLocal validates and hashes before a storage transaction starts.
// Bcrypt's default cost and display-name fallback preserve existing account behavior.
func (policy PasswordPolicy) PrepareLocal(input LocalCredentials) (NewAccount, error) {
	return policy.prepare(input, Bcrypt{})
}

// prepare applies the same field rules for every password codec.
func (policy PasswordPolicy) prepare(input LocalCredentials, passwords Passwords) (NewAccount, error) {
	if err := policy.Validate(input.Password); err != nil {
		return NewAccount{}, err
	}
	hash, err := passwords.Hash(input.Password)
	if err != nil {
		return NewAccount{}, err
	}
	displayName := strings.TrimSpace(input.DisplayName)
	if displayName == "" {
		displayName = strings.TrimSpace(input.Username)
	}
	return NewAccount{
		Username: input.Username, Email: input.Email, PasswordHash: hash,
		DisplayName: displayName, Active: input.Active,
	}, nil
}

// Validate checks the configured character requirements before hashing a new password.
func (policy PasswordPolicy) Validate(password string) error {
	reasons := make([]string, 0, 5)
	if policy.MinLength > 0 && utf8.RuneCountInString(password) < policy.MinLength {
		reasons = append(reasons, fmt.Sprintf("be at least %d characters", policy.MinLength))
	}
	var upper, lower, number, symbol bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsNumber(r):
			number = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			symbol = true
		}
	}
	if policy.RequireUpper && !upper {
		reasons = append(reasons, "include an uppercase letter")
	}
	if policy.RequireLower && !lower {
		reasons = append(reasons, "include a lowercase letter")
	}
	if policy.RequireNumber && !number {
		reasons = append(reasons, "include a number")
	}
	if policy.RequireSymbol && !symbol {
		reasons = append(reasons, "include a symbol")
	}
	if len(reasons) != 0 {
		return weakPasswordError("password must " + strings.Join(reasons, ", "))
	}
	return nil
}

// weakPasswordError retains actionable policy feedback with a stable denial sentinel.
type weakPasswordError string

// Error returns the unmet password requirements.
func (err weakPasswordError) Error() string { return string(err) }

// Unwrap permits errors.Is to distinguish policy denials from hashing failures.
func (err weakPasswordError) Unwrap() error { return ErrWeakPassword }

// String keeps secret fields out of ordinary diagnostics.
func (LocalCredentials) String() string { return "[redacted local credentials]" }

// GoString keeps secret fields out of Go-syntax diagnostics.
func (value LocalCredentials) GoString() string { return value.String() }

// String keeps secret fields out of ordinary diagnostics.
func (NewAccount) String() string { return "[redacted prepared account]" }

// GoString keeps secret fields out of Go-syntax diagnostics.
func (value NewAccount) GoString() string { return value.String() }

// PasswordFeedback returns the unmet requirements safe to show to an account
// holder. It discards private context added by applications wrapping the error.
// Unrelated errors return an empty string.
func PasswordFeedback(err error) string {
	var policy weakPasswordError
	if errors.As(err, &policy) {
		return policy.Error()
	}
	if errors.Is(err, bcrypt.ErrPasswordTooLong) {
		return "password must be at most 72 bytes"
	}
	if errors.Is(err, ErrWeakPassword) {
		return ErrWeakPassword.Error()
	}
	return ""
}

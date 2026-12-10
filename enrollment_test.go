package auth_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/goforj/auth"
	"golang.org/x/crypto/bcrypt"
)

// TestPrepareLocal preserves legacy policy feedback, Unicode rules, and bcrypt storage compatibility.
func TestPrepareLocal(t *testing.T) {
	policy := auth.PasswordPolicy{MinLength: 8, RequireUpper: true, RequireLower: true, RequireNumber: true, RequireSymbol: true}
	for _, tc := range []struct {
		name, password, reason string
	}{
		{"length", "Aa1!", "be at least 8 characters"},
		{"upper", "abcdef1!", "include an uppercase letter"},
		{"lower", "ABCDEF1!", "include a lowercase letter"},
		{"number", "Abcdefg!", "include a number"},
		{"symbol", "Abcdefg1", "include a symbol"},
		{"runes", "Ää１!", "be at least 8 characters"},
		{"space", "Abcdef1 ", "include a symbol"},
		{"combined", "", "be at least 8 characters, include an uppercase letter, include a lowercase letter, include a number, include a symbol"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account, err := policy.PrepareLocal(auth.LocalCredentials{Password: tc.password})
			if !errors.Is(err, auth.ErrWeakPassword) || err.Error() != "password must "+tc.reason || account != (auth.NewAccount{}) {
				t.Fatalf("account = %+v, error = %v", account, err)
			}
		})
	}
	input := auth.LocalCredentials{Username: " Alice ", Email: "Alice@example.com", Password: "Äbcdef１☀", DisplayName: " Alice Example ", Active: true}
	account, err := policy.PrepareLocal(input)
	if err != nil {
		t.Fatal(err)
	}
	if account.Username != input.Username || account.Email != input.Email || account.DisplayName != "Alice Example" || !account.Active {
		t.Fatal("prepared account changed application fields")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(account.PasswordHash), []byte(input.Password)); err != nil {
		t.Fatal(err)
	}
	if cost, err := bcrypt.Cost([]byte(account.PasswordHash)); err != nil || cost != bcrypt.DefaultCost {
		t.Fatalf("cost = %d, error = %v", cost, err)
	}
	input.DisplayName = " \t "
	account, err = policy.PrepareLocal(input)
	if err != nil || account.DisplayName != "Alice" {
		t.Fatalf("fallback name = %q, error = %v", account.DisplayName, err)
	}
}

// TestDisabledPolicyAndBcryptLimit distinguishes explicit policy relaxation from bcrypt's byte limit.
func TestDisabledPolicyAndBcryptLimit(t *testing.T) {
	policy := auth.PasswordPolicy{}
	if _, err := policy.PrepareLocal(auth.LocalCredentials{}); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.PrepareLocal(auth.LocalCredentials{Password: strings.Repeat("a", 72)}); err != nil {
		t.Fatal(err)
	}
	for _, password := range []string{strings.Repeat("a", 73), strings.Repeat("ä", 37)} {
		account, err := policy.PrepareLocal(auth.LocalCredentials{Password: password})
		if !errors.Is(err, bcrypt.ErrPasswordTooLong) || account != (auth.NewAccount{}) {
			t.Fatalf("expected bcrypt length error, got %v", err)
		}
	}
}

// TestPreparationEntropyFailure prevents an account from reaching storage without a securely salted hash.
func TestPreparationEntropyFailure(t *testing.T) {
	original := rand.Reader
	t.Cleanup(func() { rand.Reader = original })
	rand.Reader = bytes.NewReader(nil)
	account, err := (auth.PasswordPolicy{}).PrepareLocal(auth.LocalCredentials{Password: "Secret-pass"})
	if !errors.Is(err, io.EOF) || account != (auth.NewAccount{}) {
		t.Fatalf("expected entropy failure, got %v", err)
	}
}

// TestPasswordFeedback strips private error context while retaining actionable policy feedback.
func TestPasswordFeedback(t *testing.T) {
	weak := auth.PasswordPolicy{MinLength: 8}.Validate("short")
	for _, test := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("private lookup: %w", weak), "password must be at least 8 characters"},
		{fmt.Errorf("private account: %w", auth.ErrWeakPassword), "weak password"},
		{fmt.Errorf("private hash context: %w", bcrypt.ErrPasswordTooLong), "password must be at most 72 bytes"},
		{errors.New("storage credentials unavailable"), ""},
		{nil, ""},
	} {
		if got := auth.PasswordFeedback(test.err); got != test.want {
			t.Fatalf("feedback = %q, want %q", got, test.want)
		}
	}
}

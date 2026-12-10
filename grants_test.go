package auth_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/goforj/auth"
	"golang.org/x/crypto/bcrypt"
)

// TestGrantTokens preserves legacy wire compatibility while preventing accidental credential logging.
func TestGrantTokens(t *testing.T) {
	reset, err := auth.NewResetToken()
	if err != nil {
		t.Fatal(err)
	}
	verification, err := auth.NewVerificationToken()
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []interface {
		Encode() string
		Digest() string
		String() string
	}{reset, verification} {
		encoded := token.Encode()
		if len(encoded) != 43 {
			t.Fatalf("token length %d", len(encoded))
		}
		sum := sha256.Sum256([]byte(encoded))
		if token.Digest() != hex.EncodeToString(sum[:]) {
			t.Fatal("legacy digest changed")
		}
		if strings.Contains(fmt.Sprintf("%v %#v", token, token), encoded) {
			t.Fatal("token leaked in diagnostic formatting")
		}
	}
	parsedReset, err := auth.ParseResetToken(" " + reset.Encode() + "\n")
	if err != nil || parsedReset.Digest() != reset.Digest() {
		t.Fatal("reset round trip failed")
	}
	parsedVerification, err := auth.ParseVerificationToken(verification.Encode())
	if err != nil || parsedVerification.Digest() != verification.Digest() {
		t.Fatal("verification round trip failed")
	}
	for _, malformed := range []string{"", "short", strings.Repeat("!", 43), strings.Repeat("A", 42) + "B", reset.Encode() + "="} {
		if _, err := auth.ParseResetToken(malformed); !errors.Is(err, auth.ErrInvalidGrant) {
			t.Fatalf("accepted malformed reset token: %v", err)
		}
		if _, err := auth.ParseVerificationToken(malformed); !errors.Is(err, auth.ErrInvalidGrant) {
			t.Fatalf("accepted malformed verification token: %v", err)
		}
	}
	if (auth.ResetToken{}).Digest() != "" || (auth.VerificationToken{}).Digest() != "" {
		t.Fatal("zero-value token has a usable digest")
	}
}

// TestGrantEntropyFailure rejects issuance before an incomplete bearer can be persisted.
func TestGrantEntropyFailure(t *testing.T) {
	original := rand.Reader
	t.Cleanup(func() { rand.Reader = original })
	rand.Reader = bytes.NewReader(nil)
	if token, err := auth.NewResetToken(); !errors.Is(err, io.EOF) || token.Encode() != "" {
		t.Fatalf("reset entropy failure: %v", err)
	}
	if token, err := auth.NewVerificationToken(); !errors.Is(err, io.EOF) || token.Encode() != "" {
		t.Fatalf("verification entropy failure: %v", err)
	}
}

// TestReplacementPasswordPolicy keeps replacement preparation aligned with account enrollment.
func TestReplacementPasswordPolicy(t *testing.T) {
	policy := auth.PasswordPolicy{MinLength: 8}
	if _, err := policy.Hash("short"); !errors.Is(err, auth.ErrWeakPassword) {
		t.Fatalf("weak replacement: %v", err)
	}
	if _, err := policy.Hash(strings.Repeat("x", 73)); err == nil {
		t.Fatal("accepted password exceeding bcrypt's byte limit")
	}
	hash, err := policy.Hash("strong-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte("strong-password")); err != nil {
		t.Fatal(err)
	}
}

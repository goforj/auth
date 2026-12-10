package session_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/goforj/auth/session"
)

// TestRefreshCompatibility checks historical cookie encoding and the database digest independently.
func TestRefreshCompatibility(t *testing.T) {
	secret := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	encoded := "browser." + secret
	sum := sha256.Sum256([]byte(secret))
	digest := hex.EncodeToString(sum[:])
	token, err := session.ParseRefreshToken(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if token.SessionID() != "browser" || token.Encode() != encoded || token.Digest() != digest || !token.Matches(digest) {
		t.Fatal("refresh credential disagrees with historical format")
	}
	id, err := session.NewSessionID()
	if err != nil || len(id) != 32 {
		t.Fatal("invalid generated session ID")
	}
	first, err := session.NewRefreshToken(id)
	if err != nil {
		t.Fatal(err)
	}
	next, err := session.NewRefreshToken(id)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := session.ParseRefreshToken(first.Encode())
	if err != nil || parsed != first || next.Matches(first.Digest()) {
		t.Fatal("invalid generated credential or reused secret")
	}
	if display := fmt.Sprintf("%v %+v %#v", token, token, token); strings.Contains(display, secret) {
		t.Fatal("credential exposed in diagnostic")
	}
}

// TestRefreshValidation checks invalid encoding and unusable zero values.
func TestRefreshValidation(t *testing.T) {
	for _, id := range []string{"", " browser", "two.parts"} {
		if _, err := session.NewRefreshToken(id); !errors.Is(err, session.ErrInvalidRefresh) {
			t.Fatal("accepted invalid session ID")
		}
	}
	for _, value := range []string{"", "browser", "." + strings.Repeat("A", 43), "browser.short", "browser." + strings.Repeat("+", 43), "browser." + strings.Repeat("A", 42) + "B"} {
		if _, err := session.ParseRefreshToken(value); !errors.Is(err, session.ErrInvalidRefresh) {
			t.Fatal("accepted malformed credential")
		}
	}
	var zero session.RefreshToken
	if zero.Encode() != "" || zero.Digest() != "" || zero.Matches("") {
		t.Fatal("zero value acted as credential")
	}
}

// TestEntropyFailure ensures callers receive no credential if the system entropy source fails.
func TestEntropyFailure(t *testing.T) {
	original := rand.Reader
	t.Cleanup(func() { rand.Reader = original })
	rand.Reader = bytes.NewReader(nil)
	if _, err := session.NewSessionID(); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if token, err := session.NewRefreshToken("browser"); !errors.Is(err, io.EOF) || token.Encode() != "" {
		t.Fatal("unexpected refresh credential")
	}
}

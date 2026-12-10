package session

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"strings"
)

// ErrInvalidRefresh indicates an unusable opaque refresh credential.
var ErrInvalidRefresh = errors.New("auth: invalid refresh token")

// RefreshToken binds one session ID to the secret presented by its browser.
type RefreshToken struct {
	id     string
	secret string
}

// NewSessionID generates the stable identifier used for the lifetime of a session row.
func NewSessionID() (string, error) {
	return randomToken(24)
}

// NewRefreshToken generates a new secret for issuance or rotation of the named session.
func NewRefreshToken(sessionID string) (RefreshToken, error) {
	if !validSessionID(sessionID) {
		return RefreshToken{}, ErrInvalidRefresh
	}
	secret, err := randomToken(32)
	if err != nil {
		return RefreshToken{}, err
	}
	return RefreshToken{id: sessionID, secret: secret}, nil
}

// ParseRefreshToken decodes the browser credential. Match its digest against the named session before use.
func ParseRefreshToken(encoded string) (RefreshToken, error) {
	id, secret, ok := strings.Cut(strings.TrimSpace(encoded), ".")
	if !ok || !validSessionID(id) || len(secret) != base64.RawURLEncoding.EncodedLen(32) {
		return RefreshToken{}, ErrInvalidRefresh
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(secret)
	if err != nil || len(decoded) != 32 {
		return RefreshToken{}, ErrInvalidRefresh
	}
	return RefreshToken{id: id, secret: secret}, nil
}

// SessionID identifies the persisted session whose digest must be checked.
func (t RefreshToken) SessionID() string { return t.id }

// Encode returns the bearer value for the browser cookie.
func (t RefreshToken) Encode() string {
	if t.id == "" {
		return ""
	}
	return t.id + "." + t.secret
}

// Digest returns the SHA-256 hex digest stored in the existing session table.
func (t RefreshToken) Digest() string {
	if t.secret == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(t.secret))
	return hex.EncodeToString(sum[:])
}

// Matches verifies the presented secret against the session's stored digest.
func (t RefreshToken) Matches(digest string) bool {
	return t.secret != "" && subtle.ConstantTimeCompare([]byte(t.Digest()), []byte(digest)) == 1
}

// String redacts the bearer credential from formatted diagnostic messages.
func (RefreshToken) String() string { return "[redacted refresh token]" }

// GoString keeps Go-syntax diagnostic formatting from revealing the credential.
func (t RefreshToken) GoString() string { return t.String() }

// randomToken returns URL-safe, unpadded random bytes compatible with existing GoForj cookies.
func randomToken(size int) (string, error) {
	buf := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

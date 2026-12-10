package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// ErrInvalidGrant identifies a missing, expired, used, or incorrectly bound recovery grant.
var ErrInvalidGrant = errors.New("auth: invalid grant")

// ResetToken is an opaque password recovery credential with the legacy URL-safe wire format.
type ResetToken struct{ secret string }

// VerificationToken is an opaque address verification credential with the legacy URL-safe wire format.
type VerificationToken struct{ secret string }

// NewResetToken creates a password recovery secret suitable for delivery after commit.
func NewResetToken() (ResetToken, error) {
	secret, err := newGrantSecret()
	return ResetToken{secret}, err
}

// NewVerificationToken creates an address verification secret suitable for delivery after commit.
func NewVerificationToken() (VerificationToken, error) {
	secret, err := newGrantSecret()
	return VerificationToken{secret}, err
}

// ParseResetToken accepts the existing 32-byte, unpadded URL-safe token format.
func ParseResetToken(encoded string) (ResetToken, error) {
	secret, err := parseGrantSecret(encoded)
	return ResetToken{secret}, err
}

// ParseVerificationToken accepts the existing 32-byte, unpadded URL-safe token format.
func ParseVerificationToken(encoded string) (VerificationToken, error) {
	secret, err := parseGrantSecret(encoded)
	return VerificationToken{secret}, err
}

// Encode exposes the bearer value solely for intentional delivery or local development output.
func (token ResetToken) Encode() string { return token.secret }

// Digest returns the existing SHA-256 hex storage representation.
func (token ResetToken) Digest() string { return grantDigest(token.secret) }

// String redacts the recovery credential in diagnostic formatting.
func (ResetToken) String() string { return "[redacted reset token]" }

// GoString redacts the recovery credential in Go-syntax diagnostic formatting.
func (token ResetToken) GoString() string { return token.String() }

// Encode exposes the bearer value solely for intentional delivery or local development output.
func (token VerificationToken) Encode() string { return token.secret }

// Digest returns the existing SHA-256 hex storage representation.
func (token VerificationToken) Digest() string { return grantDigest(token.secret) }

// String redacts the verification credential in diagnostic formatting.
func (VerificationToken) String() string { return "[redacted verification token]" }

// GoString redacts the verification credential in Go-syntax diagnostic formatting.
func (token VerificationToken) GoString() string { return token.String() }

// GrantClient records the browser metadata attached to a recovery request.
type GrantClient struct {
	UserAgent string
	IPAddress string
}

// PasswordResetDelivery contains only the intended recipient and purpose-specific recovery link data.
type PasswordResetDelivery struct {
	AccountID int64
	Recipient string
	Token     ResetToken
	ExpiresAt time.Time
	Client    GrantClient
}

// EmailVerificationDelivery binds delivery to the exact address captured by the committed grant.
type EmailVerificationDelivery struct {
	AccountID int64
	Recipient string
	Token     VerificationToken
	ExpiresAt time.Time
	Client    GrantClient
}

// GrantDelivery sends branded messages after storage commits; it must not perform account writes.
type GrantDelivery interface {
	SendPasswordReset(context.Context, PasswordResetDelivery) error
	SendEmailVerification(context.Context, EmailVerificationDelivery) error
}

// GrantRequestResult preserves a uniform accepted response while exposing delivery failures privately.
// Token is populated only when trusted composition explicitly enables local development exposure.
type GrantRequestResult struct {
	Token         string `json:"token,omitempty"`
	DeliveryError error  `json:"-"`
}

// Hash validates and prepares a replacement password before opening a storage transaction.
func (policy PasswordPolicy) Hash(password string) (string, error) {
	if err := policy.Validate(password); err != nil {
		return "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(hash), err
}

// newGrantSecret preserves the established bearer format without persisting the secret.
func newGrantSecret() (string, error) {
	var raw [32]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

// parseGrantSecret rejects ambiguous encodings before they reach storage.
func parseGrantSecret(encoded string) (string, error) {
	encoded = strings.TrimSpace(encoded)
	if len(encoded) != base64.RawURLEncoding.EncodedLen(32) {
		return "", ErrInvalidGrant
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) != 32 {
		return "", ErrInvalidGrant
	}
	return encoded, nil
}

// grantDigest keeps malformed zero-value tokens from matching a stored grant.
func grantDigest(secret string) string {
	if secret == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// String keeps secret fields out of ordinary diagnostics.
func (GrantRequestResult) String() string { return "[redacted grant outcome]" }

// GoString keeps secret fields out of Go-syntax diagnostics.
func (value GrantRequestResult) GoString() string { return value.String() }

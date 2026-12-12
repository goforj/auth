package auth

import "golang.org/x/crypto/bcrypt"

// placeholder preserves bcrypt work for missing users without accepting a credential.
const placeholder = "$2a$10$7EqJtq98hPqEX7fNZaFWoOHi9r4XN0S7MsOoJ162i3A1Q9nX6F6e6"

// Passwords pairs new password encoding with verification of an existing hash.
// Verify receives an empty hash for a missing credential and should perform dummy work.
// Return false, nil for a mismatch and a non-nil error for an unavailable verifier.
type Passwords interface {
	Hash(password string) (string, error)
	Verify(encoded, password string) (bool, error)
}

// Bcrypt uses the original cost and missing-account comparison.
type Bcrypt struct{}

// Hash prepares the stored representation outside the account transaction.
func (Bcrypt) Hash(password string) (string, error) {
	encoded, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(encoded), err
}

// Verify retains the provider-only placeholder for backward compatibility.
func (Bcrypt) Verify(encoded, password string) (bool, error) {
	if encoded == "" {
		encoded = placeholder
	}
	matches := bcrypt.CompareHashAndPassword([]byte(encoded), []byte(password)) == nil
	return matches && encoded != placeholder, nil
}

// HasLocalPassword excludes provider-only placeholders and unrecognized encodings.
func (Bcrypt) HasLocalPassword(hash string) bool {
	_, err := bcrypt.Cost([]byte(hash))
	return err == nil && hash != placeholder
}

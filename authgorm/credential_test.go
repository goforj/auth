package authgorm

import (
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// TestLocalPasswordAvailability covers both legacy and current provider-only account representations.
func TestLocalPasswordAvailability(t *testing.T) {
	for _, hash := range []string{invalidPasswordHash, "", "invalid-bcrypt"} {
		if hasLocalPassword(hash) {
			t.Fatal("provider-only account advertised a local credential")
		}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("fixture-only"), bcrypt.MinCost)
	if err != nil || !hasLocalPassword(string(hash)) {
		t.Fatal("local password unavailable", err)
	}
}

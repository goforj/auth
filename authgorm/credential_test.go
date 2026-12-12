package authgorm

import (
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// TestLocalPasswordAvailability covers both legacy and current provider-only account representations.
func TestLocalPasswordAvailability(t *testing.T) {
	for _, hash := range []string{"$2a$10$7EqJtq98hPqEX7fNZaFWoOHi9r4XN0S7MsOoJ162i3A1Q9nX6F6e6", "", "invalid-bcrypt"} {
		if (oauthAccountRecord{PasswordHash: hash}).account().HasLocalPassword {
			t.Fatal("provider-only account advertised a local credential")
		}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("fixture-only"), bcrypt.MinCost)
	if err != nil || !(oauthAccountRecord{PasswordHash: string(hash)}).account().HasLocalPassword {
		t.Fatal("local password unavailable", err)
	}
}

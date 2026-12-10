package auth_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/goforj/auth"
)

// TestCredentialDiagnostics keeps secrets out of the formats used by logs, errors, and test assertions.
func TestCredentialDiagnostics(t *testing.T) {
	const secret = "diagnostic-secret-fixture"
	for _, value := range []any{
		auth.LocalCredentials{Password: secret}, auth.NewAccount{PasswordHash: secret},
		auth.LoginInput{Password: secret}, auth.Credential{PasswordHash: secret},
		auth.GrantRequestResult{Token: secret, DeliveryError: errors.New(secret)},
	} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if got := fmt.Sprintf(format, value); strings.Contains(got, secret) || !strings.Contains(got, "redacted") {
				t.Fatalf("%T does not redact %s", value, format)
			}
		}
	}
}

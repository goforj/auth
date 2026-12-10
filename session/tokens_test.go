package session_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/goforj/auth/session"
)

// TestTokenPairDiagnostics keeps access and refresh bearer values out of both diagnostic formats.
func TestTokenPairDiagnostics(t *testing.T) {
	pair := session.TokenPair{AccessToken: "private-access", RefreshToken: "private-refresh"}
	for _, formatted := range []string{pair.String(), pair.GoString(), fmt.Sprintf("%v %#v", pair, pair)} {
		if strings.Contains(formatted, pair.AccessToken) || strings.Contains(formatted, pair.RefreshToken) {
			t.Fatal("browser credentials leaked in diagnostics")
		}
	}
}

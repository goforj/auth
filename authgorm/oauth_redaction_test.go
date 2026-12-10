package authgorm_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
)

// TestOAuthLifecycleDiagnosticsRedactBindings keeps browser and session proof out of default diagnostics.
func TestOAuthLifecycleDiagnosticsRedactBindings(t *testing.T) {
	const marker = "private-lifecycle-fixture-marker"
	start := authgorm.OAuthStart{AuthorizationURL: "https://provider.example?state=" + marker, State: marker, BrowserBinding: marker}
	input := authgorm.OAuthCompleteInput{State: marker, Code: marker, BrowserBinding: marker, Principal: auth.Principal{AccountID: 1, SessionID: marker}}
	begin := authgorm.OAuthStartInput{Link: &input.Principal}
	result := authgorm.OAuthResult{Login: auth.LoginResult{Username: marker}}
	for _, value := range []any{start, &start, input, &input, begin, &begin, result, &result} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if strings.Contains(fmt.Sprintf(format, value), marker) {
				t.Fatalf("%T %s diagnostic leaks binding", value, format)
			}
		}
		got, err := json.Marshal(value)
		if err != nil || strings.Contains(string(got), marker) {
			t.Fatalf("%T JSON leaks binding or failed: %v", value, err)
		}
	}
	if start.State != marker || start.BrowserBinding != marker || input.Code != marker || input.Principal.SessionID != marker {
		t.Fatal("redaction changed explicit adapter fields")
	}
}

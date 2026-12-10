package auth_test

import (
	"context"
	"testing"

	"github.com/goforj/auth"
)

// TestPrincipalScope verifies that anonymous and unrelated requests cannot inherit another request's identity.
func TestPrincipalScope(t *testing.T) {
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	authenticated := auth.Principal{AccountID: 5, SessionID: "member-session"}
	request := auth.WithPrincipal(base, authenticated)
	if got, ok := auth.FromContext(request); !ok || got != authenticated {
		t.Fatalf("principal = %v, present = %v", got, ok)
	}
	for _, anonymous := range []context.Context{
		base,
		auth.WithPrincipal(base, auth.Principal{AccountID: -1, SessionID: "missing-account"}),
		auth.WithPrincipal(base, auth.Principal{AccountID: 5}),
	} {
		if got, ok := auth.FromContext(anonymous); ok || got != (auth.Principal{}) {
			t.Fatalf("unexpected identity %v", got)
		}
	}
	cancel()
	if request.Err() != context.Canceled {
		t.Fatal("authenticated request lost parent cancellation")
	}
}

package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// misboundGrantTx simulates a Project returning the wrong account from its lock.
type misboundGrantTx struct {
	GrantTx
	id int64
}

// Lock returns a different identity without performing any side effects.
func (t misboundGrantTx) Lock(context.Context, int64) (GrantAccount, error) {
	return GrantAccount{ID: t.id}, nil
}

// TestGrantIdentity rejects wrong and empty IDs before an update can reach the wrong account.
func TestGrantIdentity(t *testing.T) {
	for _, tc := range []struct{ id, returned int64 }{{1, 2}, {0, 0}} {
		if _, err := lockGrantAccount(t.Context(), misboundGrantTx{id: tc.returned}, tc.id); !errors.Is(err, ErrAccountNotFound) {
			t.Fatalf("identity mismatch: %v", err)
		}
	}
}

// TestGrantFormatting checks that both standard and diagnostic output redact stored material.
func TestGrantFormatting(t *testing.T) {
	for _, v := range []any{Grant{TokenHash: "private", CredentialFingerprint: "private"}, GrantAccount{PasswordHash: "private"}} {
		if strings.Contains(fmt.Sprintf("%v %#v", v, v), "private") {
			t.Fatal("unredacted grant fields")
		}
	}
}

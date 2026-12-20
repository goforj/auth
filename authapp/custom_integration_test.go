//go:build integration

package authapp

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/goforj/auth/ormauth"
	"goforj.dev/orm"
)

// TestCustomInsert checks rollback from a required Project-owned write.
func TestCustomInsert(t *testing.T) {
	s := testService(t, true)
	aborted := errors.New("department unavailable")
	s.options.CreateAccount = func(ctx context.Context, tx orm.DB, account ormauth.NewAccount) (int64, error) {
		if _, err := ormauth.CreateAccount(ctx, tx, account); err != nil {
			return 0, err
		}
		return 0, aborted
	}
	password := rand.Text() + "Aa1!"
	if _, err := s.CreateUser(t.Context(), "river", "river@example.test", password, "River", true); !errors.Is(err, aborted) {
		t.Fatal(err)
	}
	i := ProviderIdentity{Provider: "custom", Subject: "42", Email: "river@example.test", EmailVerified: true, Username: "river"}
	if _, _, _, err := s.FindOrCreateUserFromProviderIdentity(t.Context(), i); !errors.Is(err, aborted) {
		t.Fatal(err)
	}
	s.options.CreateAccount = nil
	if _, err := s.CreateUser(t.Context(), "river", "river@example.test", password, "River", true); err != nil {
		t.Fatal(err)
	}
}

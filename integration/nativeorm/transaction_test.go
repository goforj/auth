package nativeorm

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"testing"

	"github.com/goforj/auth"
	"github.com/goforj/auth/ormauth"
	"goforj.dev/orm"
)

// TestCallerTransaction verifies that enrollment joins the App's transaction and
// that login lookup respects its writer routing and visibility rules.
func TestCallerTransaction(t *testing.T) {
	pool := openFixture(t)
	ctx := t.Context()
	cfg := orm.Config{
		Dialect: dialect(),
		Resolve: func(_ context.Context, route orm.Route) (*sql.DB, error) {
			if !route.Write {
				return nil, errors.New("unexpected replica read")
			}
			return pool, nil
		},
	}
	db := orm.Open(nil, cfg)
	account := auth.LocalCredentials{
		Username: "nested",
		Email:    "nested@example.test",
		Password: rand.Text(),
		Active:   true,
	}
	abort := errors.New("rollback enrollment")
	err := db.Transaction(ctx, func(tx orm.DB) error {
		store := ormauth.New(tx, dialect())
		id, err := store.CreateLocal(ctx, auth.PasswordPolicy{}, account)
		if err != nil {
			return err
		}
		got, err := store.ByLogin(ctx, account.Email)
		if err != nil {
			return err
		}
		if got.ID != id {
			return errors.New("lookup selected a different account")
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	var count int
	if err := pool.QueryRow("SELECT COUNT(*) FROM users WHERE username='nested'").Scan(&count); err != nil || count != 0 {
		t.Fatalf("rollback left %d accounts: %v", count, err)
	}
	store := ormauth.New(db, dialect())
	id, err := store.CreateLocal(ctx, auth.PasswordPolicy{}, account)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.ByLogin(ctx, account.Username)
	if err != nil || got.ID != id {
		t.Fatalf("lookup returned ID %d, %v", got.ID, err)
	}
	cfg.Policy = func(context.Context, orm.Route) ([]orm.Constraint, error) {
		return []orm.Constraint{{Column: "id", Value: id + 1}}, nil
	}
	restricted := ormauth.New(orm.Open(nil, cfg), dialect())
	if _, err := restricted.ByLogin(ctx, account.Username); !errors.Is(err, auth.ErrAccountNotFound) {
		t.Fatalf("expected policy to exclude account, got %v", err)
	}
}

// TestUnknownDialect rejects unsupported locking behavior before the first write.
func TestUnknownDialect(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("accepted unknown dialect")
		}
	}()
	ormauth.New(orm.DB{}, "unknown")
}

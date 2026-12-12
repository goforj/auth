package main

import (
	"context"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/session"
	"gorm.io/gorm"
)

// run keeps the example account and database binding outside the HTTP routes.
func run(ctx context.Context, db *gorm.DB, signer *session.AccessTokens) error {
	store := authgorm.New(db)
	enroll := store.Enrollment(auth.PasswordPolicy{MinLength: 12})
	_, err := enroll.CreateLocal(ctx, auth.LocalCredentials{
		Username: "alice", Email: "alice@example.test", Password: "example-only password", Active: true,
	}, authgorm.CreateAccount)
	if err != nil {
		return err
	}
	return tryLogin(routes(store, signer))
}

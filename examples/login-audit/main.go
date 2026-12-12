// Package main adds a transactional sign-in audit to the stock account adapter.
package main

import (
	"context"
	_ "embed"
	"fmt"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/examples/internal/demo"
	"github.com/goforj/auth/session"
	"gorm.io/gorm"
)

// auditSchema belongs to the Project's migration stream in a deployed App.
//
//go:embed audit.sql
var auditSchema string

// main creates the Project's audit table alongside the disposable auth schema.
func main() {
	demo.Run(run, demo.Accounts, auditSchema)
}

// run keeps the normal password, lockout, and session behavior for this App.
func run(ctx context.Context, db *gorm.DB) error {
	open := func() (*gorm.DB, error) { return db, nil }
	account := auth.LocalCredentials{
		Username: "alice", Email: "alice@example.test", Active: true,
		Password: "example-only password",
	}
	enroll := authgorm.NewEnrollment(open, auth.PasswordPolicy{MinLength: 12})
	id, err := enroll.CreateLocal(ctx, account, authgorm.CreateAccount)
	if err != nil {
		return err
	}

	// example:audit-binding
	bind := withAudit(authgorm.DefaultLocalAccounts)
	login := authgorm.NewLocalAuthentication(open, bind, auth.LoginPolicy{})
	// example:end-audit-binding
	signer, err := demo.Signer()
	if err != nil {
		return err
	}
	authenticate := profileLogin(login, signer)
	member, _, err := authenticate(ctx, auth.LoginInput{Login: account.Email, Password: account.Password})
	if err != nil {
		return err
	}
	fmt.Println("Signed in as", member.Username)
	// Signed in as alice
	var count int64
	if err := db.Table("login_events").Where("user_id = ?", id).Count(&count).Error; err != nil {
		return err
	}
	fmt.Println("Recorded sign-ins for Alice:", count)
	// Recorded sign-ins for Alice: 1
	return nil
}

// example:profile-login
// profile selects the fields this App returns at login.
type profile struct {
	Username string `json:"username"`
}

// profileLogin returns a callback suitable for LoginHandler or LoginWithCookies.
func profileLogin(login *authgorm.LocalAuthentication, signer authgorm.AccessCredentials) func(context.Context, auth.LoginInput) (profile, session.TokenPair, error) {
	return func(ctx context.Context, input auth.LoginInput) (profile, session.TokenPair, error) {
		var member profile
		prepare := func(tx *gorm.DB, principal auth.Principal) error {
			return tx.Table("users").Select("username").Where("id = ?", principal.AccountID).Take(&member).Error
		}
		_, tokens, err := login.AuthenticateBrowser(ctx, input, signer, 15*time.Minute, prepare)
		if err != nil {
			return profile{}, session.TokenPair{}, err
		}
		return member, tokens, nil
	}
}

// example:end-profile-login

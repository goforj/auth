// Package main verifies an account's current email using its delivered link.
package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/examples/internal/demo"
	"gorm.io/gorm"
)

// schema adds address-bound verification grants to the example database.
//
//go:embed verification.sql
var schema string

// main runs enrollment and verification against an in-memory database.
func main() { demo.Run(run, demo.Accounts, schema) }

// run issues the link after enrollment commits and redeems it as its recipient.
func run(ctx context.Context, db *gorm.DB) error {
	open := func() (*gorm.DB, error) { return db, nil }
	passwords := auth.PasswordPolicy{MinLength: 12}
	enrollment := authgorm.NewEnrollment(open, passwords)
	account := auth.LocalCredentials{
		Username: "alice", Email: "alice@example.test", Active: true,
		Password: "example-only password",
	}
	id, err := enrollment.CreateLocal(ctx, account, authgorm.CreateAccount)
	if err != nil {
		return err
	}

	mail := &mailbox{}
	grants := authgorm.NewGrants(open, authgorm.DefaultGrantAccounts, passwords, mail, authgorm.GrantOptions{})
	// example:verify-email
	request, err := grants.RequestEmailVerification(ctx, id, auth.GrantClient{})
	if err != nil {
		return err
	}
	if request.DeliveryError != nil {
		return request.DeliveryError
	}
	// Alice opens the link sent to her current address.
	if err := grants.VerifyEmail(ctx, mail.token.Encode()); err != nil {
		return err
	}
	// example:end-verify-email
	verified, err := authgorm.DefaultGrantAccounts(db).ByLogin(ctx, account.Email)
	if err != nil {
		return err
	}
	if verified.EmailVerifiedAt == nil {
		return errors.New("email verification was not recorded")
	}
	fmt.Println("Verified email:", verified.Email)
	// Verified email: alice@example.test
	return nil
}

// mailbox stands in for the recipient's inbox.
type mailbox struct{ token auth.VerificationToken }

// SendEmailVerification retains the delivered token without logging it.
func (m *mailbox) SendEmailVerification(_ context.Context, message auth.EmailVerificationDelivery) error {
	m.token = message.Token
	return nil
}

// SendPasswordReset rejects delivery unrelated to the verification workflow.
func (*mailbox) SendPasswordReset(context.Context, auth.PasswordResetDelivery) error {
	return errors.New("unexpected password reset")
}

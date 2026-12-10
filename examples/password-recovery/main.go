// Package main resets a password using a link delivered to an in-memory mailbox.
package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/examples/internal/demo"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
)

// resets adds recovery grants to the example account schema.
//
//go:embed resets.sql
var resets string

// main runs the workflow against a disposable account.
func main() { demo.Run(run, demo.Accounts, resets) }

// run resets Alice's password, signs in again, and checks her previous session.
func run(ctx context.Context, db *gorm.DB) error {
	open := func() (*gorm.DB, error) { return db, nil }
	passwords := auth.PasswordPolicy{MinLength: 12}
	account := auth.LocalCredentials{Username: "alice", Email: "alice@example.test", Password: "original example password", Active: true}
	enroll := authgorm.NewEnrollment(open, passwords)
	if _, err := enroll.CreateLocal(ctx, account, authgorm.CreateAccount); err != nil {
		return err
	}
	// example:login
	login := authgorm.NewLocalAuthentication(open, authgorm.DefaultLocalAccounts, auth.LoginPolicy{})
	input := auth.LoginInput{Login: account.Email, Password: account.Password}
	signedIn, err := login.Authenticate(ctx, input)
	if err != nil {
		return err
	}
	fmt.Println("Signed in as", signedIn.Username)
	// Signed in as alice
	// example:end-login

	mail := &mailbox{}
	// example:request-reset
	grants := authgorm.NewGrants(open, authgorm.DefaultGrantAccounts, passwords, mail, authgorm.GrantOptions{})
	request, err := grants.RequestPasswordReset(ctx, account.Email, auth.GrantClient{})
	if err != nil {
		return err
	}
	if request.DeliveryError != nil {
		return request.DeliveryError
	}
	// example:end-request-reset

	// Alice submits the token from her email along with her new password.
	// example:reset
	const password = "replacement example password"
	if err := grants.ResetPassword(ctx, mail.token.Encode(), password); err != nil {
		return err
	}
	// example:end-reset
	after, err := login.Authenticate(ctx, auth.LoginInput{Login: account.Email, Password: password})
	if err != nil {
		return err
	}
	fmt.Println("Signed in with the new password:", after.Username)
	// Signed in with the new password: alice
	_, err = gormsession.New(open, 0).Active(ctx, signedIn.Refresh.SessionID())
	if !errors.Is(err, gormsession.ErrInactive) {
		return fmt.Errorf("expected a revoked session, got %v", err)
	}
	fmt.Println("Previous session revoked")
	// Previous session revoked
	return nil
}

// mailbox holds the message a real transport would send to the recipient.
type mailbox struct{ token auth.ResetToken }

// SendPasswordReset keeps the bearer token private to the example recipient.
func (m *mailbox) SendPasswordReset(_ context.Context, message auth.PasswordResetDelivery) error {
	m.token = message.Token
	fmt.Println("Reset email sent to", message.Recipient)
	// Reset email sent to alice@example.test
	return nil
}

// SendEmailVerification rejects delivery unrelated to the reset flow.
func (*mailbox) SendEmailVerification(context.Context, auth.EmailVerificationDelivery) error {
	return errors.New("unexpected verification email")
}

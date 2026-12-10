// Package main recovers a local account through a committed, single-use password reset.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// mailbox substitutes for the App's mail transport without printing recovery credentials.
type mailbox struct {
	db    *gorm.DB
	token auth.ResetToken
}

// SendPasswordReset checks committed storage before retaining the message for the simulated recipient.
func (mail *mailbox) SendPasswordReset(ctx context.Context, message auth.PasswordResetDelivery) error {
	var count int64
	err := mail.db.WithContext(ctx).Table("auth_password_resets").
		Where("user_id = ? AND token_hash = ? AND issued_email = ? AND used_at IS NULL", message.AccountID, message.Token.Digest(), message.Recipient).
		Count(&count).Error
	if err != nil {
		return err
	}
	if count != 1 {
		return errors.New("reset grant was not committed before delivery")
	}
	mail.token = message.Token
	fmt.Println("Reset email delivered after commit")
	// Reset email delivered after commit
	return nil
}

// SendEmailVerification rejects an unexpected workflow in this password recovery example.
func (*mailbox) SendEmailVerification(context.Context, auth.EmailVerificationDelivery) error {
	return errors.New("email verification is outside this example")
}

// main runs password recovery against an isolated SQLite database.
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

// run seeds an account and session, recovers the password, and checks the resulting access rules.
func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		return err
	}
	pool, err := db.DB()
	if err != nil {
		return err
	}
	defer pool.Close()
	// A delivery read needs the transaction's sole connection to have been released by commit.
	pool.SetMaxOpenConns(1)
	if err := db.Exec(schema).Error; err != nil {
		return err
	}
	if err := db.AutoMigrate(&gormsession.Record{}); err != nil {
		return err
	}
	open := func() (*gorm.DB, error) { return db, nil }
	passwords := auth.PasswordPolicy{MinLength: 12}
	enrollment := authgorm.NewEnrollment(open, passwords)
	if _, err := enrollment.CreateLocal(ctx, auth.LocalCredentials{
		Username: "alice", Email: "alice@example.test", Password: "original example password", Active: true,
	}, authgorm.CreateAccount); err != nil {
		return err
	}
	login := authgorm.NewLocalAuthentication(open, authgorm.DefaultLocalAccounts, auth.LoginPolicy{})
	signedIn, err := login.Authenticate(ctx, auth.LoginInput{Login: "alice", Password: "original example password"})
	if err != nil {
		return err
	}
	mail := &mailbox{db: db}
	// example:reset
	grants := authgorm.NewGrants(open, authgorm.DefaultGrantAccounts, passwords, mail, authgorm.GrantOptions{})
	request, err := grants.RequestPasswordReset(ctx, "alice@example.test", auth.GrantClient{})
	if err != nil {
		return err
	}
	if request.DeliveryError != nil {
		return request.DeliveryError
	}
	// The recipient submits the token from the email alongside the replacement password.
	if err := grants.ResetPassword(ctx, mail.token.Encode(), "replacement example password"); err != nil {
		return err
	}
	fmt.Println("Password reset completed")
	// Password reset completed
	// example:end
	if request.Token != "" {
		return errors.New("request exposed a recovery token")
	}
	if _, err := login.Authenticate(ctx, auth.LoginInput{Login: "alice", Password: "replacement example password"}); err != nil {
		return fmt.Errorf("replacement password login: %w", err)
	}
	fmt.Println("Replacement password accepted")
	// Replacement password accepted
	if _, err := login.Authenticate(ctx, auth.LoginInput{Login: "alice", Password: "original example password"}); !errors.Is(err, auth.ErrInvalidCredentials) {
		return fmt.Errorf("original password should be rejected, got %v", err)
	}
	fmt.Println("Original password rejected")
	// Original password rejected
	if _, err := gormsession.New(open, 0).Active(ctx, signedIn.Refresh.SessionID()); !errors.Is(err, gormsession.ErrInactive) {
		return fmt.Errorf("existing session should be revoked, got %v", err)
	}
	fmt.Println("Existing session revoked")
	// Existing session revoked
	if err := grants.ResetPassword(ctx, mail.token.Encode(), "another example password"); !errors.Is(err, auth.ErrInvalidGrant) {
		return fmt.Errorf("used reset token should be rejected, got %v", err)
	}
	fmt.Println("Used reset token rejected")
	// Used reset token rejected
	return nil
}

// schema belongs to this disposable App and includes the grant bindings required by the stock adapter.
const schema = `CREATE TABLE users (
	id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE, display_name TEXT,
	password_hash TEXT, active BOOLEAN, email_verified_at DATETIME,
	failed_login_attempts INTEGER NOT NULL DEFAULT 0, locked_until DATETIME,
	last_login_at DATETIME, last_seen_at DATETIME, created_at DATETIME, updated_at DATETIME
);
CREATE TABLE auth_login_attempts (
	id INTEGER PRIMARY KEY, scope TEXT NOT NULL, identifier TEXT NOT NULL, ip_address TEXT NOT NULL,
	failed_attempts INTEGER NOT NULL DEFAULT 0, first_failed_at DATETIME, last_failed_at DATETIME,
	blocked_until DATETIME, created_at DATETIME, updated_at DATETIME,
	UNIQUE(scope, identifier, ip_address)
);
CREATE TABLE auth_password_resets (
	id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, token_hash TEXT NOT NULL UNIQUE,
	issued_email TEXT NOT NULL, credential_fingerprint TEXT NOT NULL,
	expires_at DATETIME NOT NULL, used_at DATETIME, user_agent TEXT, ip_address TEXT,
	created_at DATETIME, updated_at DATETIME
);`

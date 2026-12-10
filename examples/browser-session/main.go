// Package main demonstrates persistent browser sessions using an in-memory SQLite database.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/goforj/auth/examples/internal/demo"
	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
)

// main runs a session from login through logout using an isolated database.
func main() { demo.Run(run) }

// run uses account 42 as an account whose credentials the application has already verified.
func run(ctx context.Context, db *gorm.DB) error {
	if err := db.AutoMigrate(&gormsession.Record{}); err != nil {
		return err
	}
	// example:signer
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	signer, err := session.NewAccessTokens(key[:])
	if err != nil {
		return err
	}
	// example:end-signer
	open := func() (*gorm.DB, error) { return db, nil }
	// example:create-session
	sessions := gormsession.New(open, 30*time.Minute)
	client := gormsession.Client{UserAgent: "Example browser"}
	row, refresh, err := sessions.Create(ctx, 42, 24*time.Hour, client)
	if err != nil {
		return err
	}
	// example:end-create-session
	// example:access
	access, err := signer.Sign(session.Access{
		AccountID: row.UserID, SessionID: row.ID, ExpiresAt: time.Now().Add(15 * time.Minute),
	})
	if err != nil {
		return err
	}
	active, err := sessions.Authenticate(ctx, signer, access)
	if err != nil {
		return err
	}
	fmt.Println("Signed in as account", active.UserID)
	// Signed in as account 42
	// example:end-access
	// example:rotate
	next, _, err := sessions.Rotate(ctx, refresh, 24*time.Hour, client)
	if err != nil {
		return err
	}
	fmt.Println("Refresh credential changed:", next.Digest() != refresh.Digest())
	// Refresh credential changed: true
	if err := sessions.Revoke(ctx, active.UserID, active.ID); err != nil {
		return err
	}
	_, err = sessions.Authenticate(ctx, signer, access)
	fmt.Println("Session revoked:", errors.Is(err, gormsession.ErrInactive))
	// Session revoked: true
	// example:end-rotate
	return nil
}

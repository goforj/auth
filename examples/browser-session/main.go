// Package main demonstrates persistent browser sessions using an in-memory SQLite database.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// main runs a session from login through logout using an isolated database.
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

// run uses account 42 as an account whose credentials the application has already verified.
func run() error {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open("file:browser?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		return err
	}
	sqlDB, err := db.DB()
	if err != nil {
		return err
	}
	defer sqlDB.Close()
	if err := db.AutoMigrate(&gormsession.Record{}); err != nil {
		return err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	signer, err := session.NewAccessTokens(key)
	if err != nil {
		return err
	}
	// example:open
	sessions := gormsession.New(func() (*gorm.DB, error) { return db, nil }, 30*time.Minute)
	client := gormsession.Client{UserAgent: "Example browser"}
	row, refresh, err := sessions.Create(ctx, 42, 24*time.Hour, client)
	if err != nil {
		return err
	}
	access, err := signer.Sign(session.Access{AccountID: row.UserID, SessionID: row.ID, ExpiresAt: time.Now().Add(15 * time.Minute)})
	if err != nil {
		return err
	}
	active, err := sessions.Authenticate(ctx, signer, access)
	if err != nil {
		return err
	}
	fmt.Println("Signed in as account", active.UserID)
	// Signed in as account 42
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
	// example:end
	return nil
}

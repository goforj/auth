// Package demo provides disposable SQLite storage and signing keys for the runnable examples.
package demo

import (
	"context"
	_ "embed"
	"log"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Accounts is the example application's schema for accounts, login attempts, and sessions.
//
//go:embed accounts.sql
var Accounts string

// OAuthStates adds browser-bound OAuth state to the example database.
//
//go:embed oauth.sql
var OAuthStates string

// Run gives each example a fresh database with its chosen schema.
func Run(example func(context.Context, *gorm.DB) error, schema ...string) {
	if err := run(example, schema); err != nil {
		log.Fatal(err)
	}
}

// run keeps one SQLite connection alive for the lifetime of the in-memory database.
func run(example func(context.Context, *gorm.DB) error, schema []string) error {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		return err
	}
	pool, err := db.DB()
	if err != nil {
		return err
	}
	defer pool.Close()
	pool.SetMaxOpenConns(1)
	for _, sql := range schema {
		if err := db.Exec(sql).Error; err != nil {
			return err
		}
	}
	return example(context.Background(), db)
}

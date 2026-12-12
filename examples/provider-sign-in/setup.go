// Code generated from examples/goforj-web/setup.go by make generate. DO NOT EDIT.
package main

import (
	"context"
	"crypto/rand"
	_ "embed"

	"github.com/goforj/auth/session"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// schema belongs to this disposable SQLite application.
//
//go:embed accounts.sql
var schema string

// start uses one connection so every request sees the same in-memory SQLite database.
func start() error {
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
	if err := db.Exec(schema).Error; err != nil {
		return err
	}

	// A deployed App loads a persistent secret shared by its replicas.
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	signer, err := session.NewAccessTokens(key[:])
	if err != nil {
		return err
	}
	return run(context.Background(), db, signer)
}

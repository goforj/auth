package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/examples/internal/demo"
	"github.com/goforj/auth/session"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// TestAuditRollback proves a failure on either side of session creation rolls back the whole login.
func TestAuditRollback(t *testing.T) {
	for _, table := range []string{"login_events", "auth_sessions"} {
		t.Run(table, func(t *testing.T) {
			db := auditDB(t)
			for _, sql := range []string{
				demo.Accounts, auditSchema,
				"CREATE TRIGGER reject_insert BEFORE INSERT ON " + table + " BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
			} {
				if err := db.Exec(sql).Error; err != nil {
					t.Fatal(err)
				}
			}
			if err := run(t.Context(), db); err == nil || !strings.Contains(err.Error(), "injected failure") {
				t.Fatalf("unexpected sign-in outcome: %v", err)
			}
			for _, query := range []string{
				"SELECT count(*) FROM login_events", "SELECT count(*) FROM auth_sessions",
				"SELECT count(*) FROM users WHERE last_login_at IS NOT NULL",
			} {
				var count int
				if err := db.Raw(query).Scan(&count).Error; err != nil || count != 0 {
					t.Fatalf("%s: count=%d, error=%v", query, count, err)
				}
			}
		})
	}
}

// auditDB keeps each failure case on its own in-memory SQLite connection.
func auditDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	pool.SetMaxOpenConns(1)

	return db
}

// TestAuditRequiresCompletion checks both a missing credential and a failed account query.
func TestAuditRequiresCompletion(t *testing.T) {
	db := auditDB(t)
	if err := db.Exec(auditSchema).Error; err != nil {
		t.Fatal(err)
	}
	accounts := withAudit(authgorm.DefaultLocalAccounts)(db)
	user := auth.Credential{ID: 42}
	if ok, err := accounts.CompleteLogin(t.Context(), user, time.Now()); ok || err == nil || !strings.Contains(err.Error(), "no such table: users") {
		t.Fatalf("missing accounts table: ok=%v err=%v", ok, err)
	}
	if err := db.Exec(demo.Accounts).Error; err != nil {
		t.Fatal(err)
	}
	if ok, err := accounts.CompleteLogin(t.Context(), user, time.Now()); ok || err != nil {
		t.Fatalf("missing account: ok=%v err=%v", ok, err)
	}
	var count int64
	if err := db.Table("login_events").Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("unexpected audit records: count=%d err=%v", count, err)
	}
}

// TestAuditFinalizationFailure keeps the audit, session, and profile private until a successful commit.
func TestAuditFinalizationFailure(t *testing.T) {
	for _, failure := range []string{"sign", "commit"} {
		t.Run(failure, func(t *testing.T) {
			db := auditDB(t)
			for _, statement := range []string{demo.Accounts, auditSchema} {
				if err := db.Exec(statement).Error; err != nil {
					t.Fatal(err)
				}
			}
			open := func() (*gorm.DB, error) { return db, nil }
			credentials := auth.LocalCredentials{Username: "alice", Email: "alice@example.test", Password: "example-only password", Active: true}
			if _, err := authgorm.NewEnrollment(open, auth.PasswordPolicy{}).CreateLocal(t.Context(), credentials, authgorm.CreateAccount); err != nil {
				t.Fatal(err)
			}
			signer := &session.AccessTokens{}
			if failure == "commit" {
				var err error
				signer, err = demo.Signer()
				if err != nil {
					t.Fatal(err)
				}
				if err := db.Exec("CREATE TABLE pending (id INTEGER REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED); CREATE TRIGGER delay AFTER INSERT ON login_events BEGIN INSERT INTO pending VALUES (-1); END").Error; err != nil {
					t.Fatal(err)
				}
			}
			login := authgorm.NewLocalAuthentication(open, withAudit(authgorm.DefaultLocalAccounts), auth.LoginPolicy{})
			member, pair, err := profileLogin(login, signer)(t.Context(), auth.LoginInput{Login: credentials.Username, Password: credentials.Password})
			if err == nil || member != (profile{}) || pair != (session.TokenPair{}) {
				t.Fatalf("unexpected profile result: %v", err)
			}
			if failure == "sign" && !errors.Is(err, session.ErrInvalidAccess) || failure == "commit" && !strings.Contains(err.Error(), "FOREIGN KEY") {
				t.Fatalf("wrong failure: %v", err)
			}
			var count int64
			if err := db.Raw("SELECT (SELECT count(*) FROM login_events) + (SELECT count(*) FROM auth_sessions) + (SELECT count(*) FROM users WHERE last_login_at IS NOT NULL)").Scan(&count).Error; err != nil || count != 0 {
				t.Fatalf("partial login writes: %d %v", count, err)
			}
		})
	}
}

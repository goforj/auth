// Package rawlogin demonstrates a standalone PostgreSQL consumer with no GORM imports.
package rawlogin

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authsql"
	"github.com/goforj/auth/session"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// directoryPasswords reads one existing directory format and uses bcrypt for new accounts.
type directoryPasswords struct{ auth.Bcrypt }

// Verify recognizes only the legacy cost and digest format used by this fixture.
func (p directoryPasswords) Verify(encoded, password string) (bool, error) {
	rest, ok := strings.CutPrefix(encoded, "pbkdf2-sha256$100000$")
	if !ok {
		return p.Bcrypt.Verify(encoded, password)
	}
	salt, digest, ok := strings.Cut(rest, "$")
	expected, err := hex.DecodeString(digest)
	if !ok || len(expected) != 32 || err != nil {
		return false, errors.New("invalid legacy record")
	}
	candidate, err := pbkdf2.Key(sha256.New, password, []byte(salt), 100000, 32)
	return subtle.ConstantTimeCompare(candidate, expected) == 1, err
}

// auditAccounts decorates only successful logins on the supplied database handle.
type auditAccounts struct {
	auth.Accounts
	db authsql.Executor
}

// CompleteLogin includes the sign-in event in the same transaction as the guarded write.
func (a auditAccounts) CompleteLogin(ctx context.Context, c auth.Credential, now time.Time) (bool, error) {
	matched, err := a.Accounts.CompleteLogin(ctx, c, now)
	if err != nil || !matched {
		return matched, err
	}
	_, err = a.db.ExecContext(ctx, "INSERT INTO audit(owner) VALUES($1)", c.ID)
	return err == nil, err
}

// openFixture creates a fresh schema without modifying existing Project tables.
func openFixture(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("SQLSESSIONS_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set SQLSESSIONS_POSTGRES_DSN for the raw adapter")
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test DSN")
	}
	admin := stdlib.OpenDB(*config)
	t.Cleanup(func() { admin.Close() })
	name := "raw_" + strings.ToLower(rand.Text())
	if _, err := admin.Exec("CREATE SCHEMA " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP SCHEMA " + name + " CASCADE"); err != nil {
			t.Error(err)
		}
	})
	cfg := config.Copy()
	cfg.RuntimeParams["search_path"] = name
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { db.Close() })
	var current string
	if err := db.QueryRow("SELECT current_schema()").Scan(&current); err != nil || current != name {
		t.Fatal("wrong test namespace")
	}
	for _, file := range []string{"../sqlsessions/testdata/transactions/000001_users", "../sqlsessions/testdata/transactions/000002_sessions", "../sqlsessions/testdata/transactions/000004_login_attempts", "../sqlsessions/testdata/transactions/000003_password_resets",
		"../sqlsessions/testdata/transactions/000005_email_verifications",
		"../sqlsessions/testdata/transactions/000006_identities",
		"../sqlsessions/testdata/transactions/000007_oauth_states",
		"../../authgorm/migrations/000001_grant_bindings",
		"../../authgorm/migrations/000002_oauth_bindings",
		"../../authgorm/migrations/000004_browser_sessions", "../../authgorm/migrations/000005_session_lifetime"} {
		data, err := os.ReadFile(file + ".postgres.sql")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(string(data)); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// TestDirectoryMigration checks mixed hashes, transactional overrides and failure accounting.
func TestDirectoryMigration(t *testing.T) {
	db := openFixture(t)
	store := authsql.Postgres(db).WithAccounts(func(handle authsql.Executor) auth.Accounts {
		return auditAccounts{authsql.DefaultAccounts(handle), handle}
	})
	codec := directoryPasswords{}
	service := auth.New(store).WithPasswords(codec)
	password := "employee-test-only"
	salt := rand.Text()
	digest, err := pbkdf2.Key(sha256.New, password, []byte(salt), 100000, 32)
	if err != nil {
		t.Fatal(err)
	}
	legacy := "pbkdf2-sha256$100000$" + salt + "$" + hex.EncodeToString(digest)
	current, err := service.PrepareLocal(auth.PasswordPolicy{MinLength: 12}, auth.LocalCredentials{Username: "lee", Email: "lee@example.test", Password: password, Active: true})
	if err != nil || !strings.HasPrefix(current.PasswordHash, "$2") {
		t.Fatal("new credential format")
	}
	if _, err = db.Exec("INSERT INTO users(username,email,password_hash) VALUES ('pat','pat@example.test',$1),('lee','lee@example.test',$2)", legacy, current.PasswordHash); err != nil {
		t.Fatal(err)
	}
	in := auth.LoginInput{Login: "pat", Password: password}
	if _, err = db.Exec("INSERT INTO users(username,email,password_hash) VALUES ('broken','broken@example.test','pbkdf2-sha256$100000$bad')"); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Authenticate(t.Context(), auth.LoginInput{Login: "broken", Password: password}); err == nil || errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatal("corrupt credential counted as invalid password")
	}
	if _, err = service.Authenticate(t.Context(), in); err == nil || !strings.Contains(err.Error(), "audit") {
		t.Fatalf("expected missing audit table, got %v", err)
	}
	if _, err = db.Exec("CREATE TABLE audit(owner bigint)"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := auth.NewBrowser(store, &session.AccessTokens{}).WithPasswords(codec).Login(t.Context(), in); !errors.Is(err, session.ErrInvalidAccess) {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRow("SELECT (SELECT count(*) FROM audit)+(SELECT count(*) FROM auth_sessions)+(SELECT count(*) FROM users WHERE last_login_at IS NOT NULL OR failed_login_attempts<>0)").Scan(&n); err != nil || n != 0 {
		t.Fatalf("partial login %d: %v", n, err)
	}
	if _, err := service.Authenticate(t.Context(), auth.LoginInput{Login: "pat", Password: "wrong"}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("incorrect legacy password: %v", err)
	}
	for _, login := range []string{"pat", "lee"} {
		in.Login = login
		if _, err := service.Authenticate(t.Context(), in); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.QueryRow("SELECT COUNT(DISTINCT owner) FROM audit").Scan(&n); err != nil || n != 2 {
		t.Fatalf("unexpected audit count %d: %v", n, err)
	}
}

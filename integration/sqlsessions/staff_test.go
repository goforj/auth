package sqlsessions_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/authsql"
	"github.com/goforj/auth/session"
	"gorm.io/gorm"
)

// staffDirectory uses the transaction supplied by either adapter.
type staffDirectory struct {
	db       authsql.Executor
	postgres bool
}

// query numbers the placeholders in the fixture's SQL for PostgreSQL.
func (d staffDirectory) query(s string) string {
	if d.postgres {
		for i := 1; strings.Contains(s, "?"); i++ {
			s = strings.Replace(s, "?", fmt.Sprintf("$%d", i), 1)
		}
	}
	return s
}

// ByLogin uses a badge instead of a username or email.
func (d staffDirectory) ByLogin(ctx context.Context, badge string) (auth.Credential, error) {
	var c auth.Credential
	err := d.db.QueryRowContext(ctx, d.query("SELECT id,badge,password_hash,active,failed_login_attempts,locked_until FROM staff WHERE badge=?"), badge).Scan(&c.ID, &c.Username, &c.PasswordHash, &c.Active, &c.FailedLoginAttempts, &c.LockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		err = auth.ErrAccountNotFound
	}
	return c, err
}

// RecordFailure serializes attempts across different IP addresses.
func (d staffDirectory) RecordFailure(ctx context.Context, id int64, p auth.LoginPolicy, now time.Time) (bool, error) {
	var failures int
	var until *time.Time
	err := d.db.QueryRowContext(ctx, d.query("SELECT failed_login_attempts,locked_until FROM staff WHERE id=? AND active FOR UPDATE"), id).Scan(&failures, &until)
	if err != nil {
		return false, err
	}
	if until != nil && until.After(now) {
		return true, nil
	}
	failures++
	until = nil
	if failures >= p.LockoutAttempts {
		end := now.Add(p.LockoutDuration)
		until = &end
		failures = 0
	}
	_, err = d.db.ExecContext(ctx, d.query("UPDATE staff SET failed_login_attempts=?,locked_until=? WHERE id=?"), failures, until, id)
	return until != nil, err
}

// CompleteLogin guards the password. Only SessionOwner knows the employment policy.
func (d staffDirectory) CompleteLogin(ctx context.Context, c auth.Credential, now time.Time) (bool, error) {
	result, err := d.db.ExecContext(ctx, d.query("UPDATE staff SET failed_login_attempts=0,locked_until=NULL,last_login_at=? WHERE id=? AND password_hash=? AND active AND (locked_until IS NULL OR locked_until<=?)"), now, c.ID, c.PasswordHash, now)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

// SessionOwner excludes former staff even when their password remains valid.
func (d staffDirectory) SessionOwner(ctx context.Context, id int64, lock bool) (auth.SessionOwner, error) {
	q := "SELECT id,badge FROM staff WHERE id=? AND active AND employed"
	if lock {
		q += " FOR UPDATE"
	}
	var owner auth.SessionOwner
	err := d.db.QueryRowContext(ctx, d.query(q), id).Scan(&owner.ID, &owner.Username)
	if errors.Is(err, sql.ErrNoRows) {
		err = auth.ErrAccountNotFound
	}
	return owner, err
}

// staffSigner changes eligibility after the initial session read but before the digest write.
type staffSigner struct {
	*session.AccessTokens
	change func() error
}

// Sign lets a second connection commit a change while refresh is in flight.
func (s staffSigner) Sign(a session.Access) (string, error) {
	token, err := s.AccessTokens.Sign(a)
	if err != nil {
		return "", err
	}
	return token, s.change()
}

// checkStaff runs last because it removes the stock account table from this database.
func checkStaff(t *testing.T, name string, db, other *gorm.DB, key *session.AccessTokens) {
	ctx := t.Context()
	id, in := transactionAccount(t, db, "staff01")
	for _, stmt := range []string{"ALTER TABLE users RENAME TO staff", "ALTER TABLE staff RENAME COLUMN username TO badge", "ALTER TABLE staff ADD COLUMN employed BOOLEAN NOT NULL DEFAULT TRUE"} {
		if err := db.Exec(stmt).Error; err != nil {
			t.Fatal(err)
		}
	}
	var store auth.BrowserStore
	if name == "postgres" {
		pool, err := db.DB()
		if err != nil {
			t.Fatal(err)
		}
		store = authsql.Postgres(pool).WithAccounts(func(q authsql.Executor) auth.Accounts { return staffDirectory{q, true} })
	} else {
		store = authgorm.New(db).WithAccounts(func(tx *gorm.DB) auth.Accounts { return staffDirectory{tx.Statement.ConnPool, name == "gorm-postgres"} })
	}
	b := auth.NewBrowser(store, key)
	bad := in
	bad.Password = "wrong"
	if _, _, err := b.Login(ctx, bad); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("bad password: %v", err)
	}
	_, pair, err := b.Login(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	client := session.Client{}
	change := func(stmt string) func() error { return func() error { return other.Exec(stmt, id).Error } }
	refreshDuring := func(stmt string) {
		t.Helper()
		racing := auth.NewBrowser(store, staffSigner{key, change(stmt)})
		if result, err := racing.Refresh(ctx, pair.RefreshToken, client); !errors.Is(err, auth.ErrBrowserUnauthorized) || result.IssuedTokens() != nil {
			t.Fatalf("stale refresh: %v", err)
		}
	}
	refreshDuring("UPDATE staff SET badge='staff02' WHERE id=?")
	in.Login = "staff02"
	if r, err := b.Authenticate(ctx, pair.AccessToken, "", client); err != nil || r.PublicProfile() != in.Login {
		t.Fatalf("changed badge: %q %v", r.PublicProfile(), err)
	}
	refreshDuring("UPDATE staff SET employed=false,last_login_at=NULL WHERE id=?")
	if _, err := b.Authenticate(ctx, pair.AccessToken, "", client); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("suspended access: %v", err)
	}
	if _, err := b.Refresh(ctx, pair.RefreshToken, client); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("suspended refresh: %v", err)
	}
	if user, tokens, err := b.Login(ctx, in); !errors.Is(err, auth.ErrInvalidCredentials) || user != "" || tokens != (session.TokenPair{}) {
		t.Fatalf("suspended login: %v", err)
	}
	var count int64
	if err := other.Table("staff").Where("id=? AND last_login_at IS NULL", id).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("activity escaped rollback: %d %v", count, err)
	}
	if err := other.Table("auth_sessions").Where("user_id=?", id).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("session count: %d %v", count, err)
	}
	if err := change("UPDATE staff SET employed=true WHERE id=?")(); err != nil {
		t.Fatal(err)
	}
	if r, err := b.Refresh(ctx, pair.RefreshToken, client); err != nil || r.IssuedTokens() == nil || r.PublicProfile() != in.Login {
		t.Fatalf("retry original token: %v", err)
	}
	if _, err := b.Refresh(ctx, pair.RefreshToken, client); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("replay: %v", err)
	}
}

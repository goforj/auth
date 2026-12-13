package sqlsessions_test

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/ormsession"
	_ "github.com/mattn/go-sqlite3"
	"goforj.dev/orm"
)

// nativeSchema mirrors the SQLite session table after browser and lifetime migrations.
//
//go:embed testdata/native.sqlite.sql
var nativeSchema string

// nativeSQLite opens two independent connections to one private file.
func nativeSQLite(t *testing.T) (*sql.DB, *sql.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "native.db")
	open := func() *sql.DB {
		pool, err := sql.Open("sqlite3", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pool.Close() })
		return pool
	}
	a, b := open(), open()
	if _, err := a.Exec(nativeSchema); err != nil {
		t.Fatal(err)
	}
	return a, b
}

// TestNativeSessions exercises the production migrations on both servers and a local SQLite fixture.
func TestNativeSessions(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		a, b := nativeSQLite(t)
		checkNative(t, orm.SQLite, a, b, 42, 43)
	})
	for _, dialect := range []orm.Dialect{orm.Postgres, orm.MySQL} {
		t.Run(string(dialect), func(t *testing.T) {
			dsn := os.Getenv("SQLSESSIONS_" + strings.ToUpper(string(dialect)) + "_DSN")
			if dsn == "" {
				t.Skip("requires a disposable database")
			}
			first, second := transactionDB(t, string(dialect), dsn, true)
			owner, _ := transactionAccount(t, first, "native")
			other, _ := transactionAccount(t, first, "neighbor")
			a, err := first.DB()
			if err != nil {
				t.Fatal(err)
			}
			b, err := second.DB()
			if err != nil {
				t.Fatal(err)
			}
			checkNative(t, dialect, a, b, owner, other)
		})
	}
}

// nativeLogin uses the same digest format as the browser service.
func nativeLogin(t *testing.T, id int64) auth.LoginSession {
	t.Helper()
	sid, err := session.NewSessionID()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewRefreshToken(sid)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	return auth.LoginSession{Principal: auth.Principal{AccountID: id, SessionID: sid}, Digest: token.Digest(), CreatedAt: now, ExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(time.Hour)}
}

// checkNative confirms that only committed changes are visible across pools.
func checkNative(t *testing.T, dialect orm.Dialect, a, b *sql.DB, id, other int64) {
	t.Helper()
	ctx := t.Context()
	db := orm.Open(a, orm.Config{Dialect: dialect})
	first := ormsession.New(db)
	peer := ormsession.New(orm.Open(b, orm.Config{Dialect: dialect}))
	in := nativeLogin(t, id)
	abort := errors.New("abort enrollment")
	err := db.Transaction(ctx, func(tx orm.DB) error {
		if err := ormsession.New(tx).InsertSession(ctx, in); err != nil {
			return err
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if _, err := peer.ActiveSession(ctx, in.SessionID, time.Now()); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("uncommitted login: %v", err)
	}
	if err := first.InsertSession(ctx, in); err != nil {
		t.Fatal(err)
	}
	current, err := peer.ActiveSession(ctx, in.SessionID, time.Now())
	if err != nil || current.Digest != in.Digest {
		t.Fatalf("missing login: %v", err)
	}
	next, err := session.NewRefreshToken(in.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Transaction(ctx, func(tx orm.DB) error {
		if err := ormsession.New(tx).RotateDigest(ctx, current, next.Digest(), current.ExpiresAt, session.Client{}); err != nil {
			return err
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	outcomes := make(chan error, 2)
	for _, store := range []ormsession.Store{first, peer} {
		go func() {
			outcomes <- store.RotateDigest(ctx, current, next.Digest(), current.ExpiresAt, session.Client{})
		}()
	}
	wins := 0
	for range 2 {
		if err := <-outcomes; err == nil {
			wins++
		} else if !errors.Is(err, auth.ErrBrowserUnauthorized) {
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatalf("rotation winners: %d", wins)
	}
	if err := first.Revoke(ctx, other, in.SessionID); err != nil {
		t.Fatal(err)
	}
	got, err := peer.ActiveSession(ctx, in.SessionID, time.Now())
	if err != nil || got.Digest != next.Digest() {
		t.Fatalf("unexpected session after rotation: %v", err)
	}
	if err := first.InsertSession(ctx, nativeLogin(t, id)); err != nil {
		t.Fatal(err)
	}
	if err := first.RevokeForAccount(ctx, id, in.SessionID, time.Now()); err != nil {
		t.Fatal(err)
	}
	rows, err := peer.ActiveForAccount(ctx, id, time.Now())
	if err != nil || len(rows) != 1 || rows[0].ID != in.SessionID {
		t.Fatalf("retained sessions: %d %v", len(rows), err)
	}
	if err := first.Revoke(ctx, id, in.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.ActiveSession(ctx, in.SessionID, time.Now()); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("revoked session: %v", err)
	}
}

// TestNativeLateRotation forces expiry after the database update and before the final deadline check.
func TestNativeLateRotation(t *testing.T) {
	a, b := nativeSQLite(t)
	ctx := t.Context()
	peer := ormsession.New(orm.Open(b, orm.Config{Dialect: orm.SQLite}))
	in := nativeLogin(t, 42)
	in.ExpiresAt = in.CreatedAt.Add(500 * time.Millisecond)
	if err := peer.InsertSession(ctx, in); err != nil {
		t.Fatal(err)
	}
	observed, err := peer.ActiveSession(ctx, in.SessionID, in.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	updated := false
	hooks := orm.Hooks{After: func(_ context.Context, _ orm.DB, event orm.Event) error {
		if event.Write {
			updated = true
			time.Sleep(time.Until(in.ExpiresAt))
		}
		return nil
	}}
	store := ormsession.New(orm.Open(a, orm.Config{Dialect: orm.SQLite, Hooks: hooks}))
	next, err := session.NewRefreshToken(in.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	err = store.RotateDigest(ctx, observed, next.Digest(), observed.ExpiresAt, session.Client{})
	if !updated || !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("late write: %v", err)
	}
	row, err := peer.ActiveSession(ctx, in.SessionID, in.CreatedAt)
	if err != nil || row.Digest != in.Digest {
		t.Fatalf("late rotation committed: %v", err)
	}
}

// TestNativePrimaryReads reproduces a replica that has not received a revocation yet.
func TestNativePrimaryReads(t *testing.T) {
	writer, _ := nativeSQLite(t)
	replica, _ := nativeSQLite(t)
	ctx := t.Context()
	in := nativeLogin(t, 42)
	for _, pool := range []*sql.DB{writer, replica} {
		if err := ormsession.New(orm.Open(pool, orm.Config{Dialect: orm.SQLite})).InsertSession(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	resolve := func(_ context.Context, route orm.Route) (*sql.DB, error) {
		if route.Write {
			return writer, nil
		}
		return replica, nil
	}
	store := ormsession.New(orm.Open(writer, orm.Config{Dialect: orm.SQLite, Resolve: resolve}))
	if err := store.Revoke(ctx, in.AccountID, in.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ActiveSession(ctx, in.SessionID, time.Now()); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Errorf("lookup after revocation: %v", err)
	}
	if rows, err := store.ActiveForAccount(ctx, in.AccountID, time.Now()); err != nil || len(rows) != 0 {
		t.Errorf("listed %d sessions after revocation: %v", len(rows), err)
	}
}

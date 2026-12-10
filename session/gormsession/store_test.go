package gormsession_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// openStore opens an independent database connection pool for each simulated App instance.
func openStore(t *testing.T, path string, idle time.Duration) (*gorm.DB, *gormsession.Store) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(path+"?_busy_timeout=5000"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	if err = db.AutoMigrate(&gormsession.Record{}); err != nil {
		t.Fatal(err)
	}
	return db, gormsession.New(func() (*gorm.DB, error) { return db, nil }, idle)
}

// TestLifecycle checks competing writers and cross-instance visibility against the same database.
func TestLifecycle(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "sessions.db")
	_, first := openStore(t, path, time.Hour)
	_, other := openStore(t, path, time.Hour)
	client := gormsession.Client{UserAgent: "browser"}
	row, original, err := first.Create(ctx, 42, time.Hour, client)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Renew(ctx, original, time.Hour, client); err != nil {
		t.Fatal(err)
	}
	tokens, err := session.NewAccessTokens([]byte("test-only"))
	if err != nil {
		t.Fatal(err)
	}
	access, err := tokens.Sign(session.Access{AccountID: 42, SessionID: row.ID, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Authenticate(ctx, tokens, access); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	type result struct {
		next session.RefreshToken
		err  error
	}
	results := make(chan result, 2)
	for _, store := range []*gormsession.Store{first, other} {
		go func(store *gormsession.Store) {
			<-start
			next, _, err := store.Rotate(ctx, original, time.Hour, client)
			results <- result{next, err}
		}(store)
	}
	close(start)
	var winner session.RefreshToken
	var accepted, rejected int
	for i := 0; i < 2; i++ {
		res := <-results
		switch {
		case res.err == nil:
			accepted++
			winner = res.next
		case errors.Is(res.err, gormsession.ErrInactive):
			rejected++
		default:
			t.Fatal(res.err)
		}
	}
	if accepted != 1 || rejected != 1 {
		t.Fatalf("rotation results: %d accepted, %d rejected", accepted, rejected)
	}
	if _, err = first.Renew(ctx, original, time.Hour, client); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatal("renewed old token")
	}
	if err = first.Revoke(ctx, 43, row.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = other.Renew(ctx, winner, time.Hour, client); err != nil {
		t.Fatal(err)
	}
	if err = first.Revoke(ctx, 42, row.ID); err != nil {
		t.Fatal(err)
	}
	if err = first.Revoke(ctx, 42, row.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = other.Authenticate(ctx, tokens, access); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatal("accepted revoked session")
	}
	if _, _, err = other.Rotate(ctx, winner, time.Hour, client); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatal("rotated revoked session")
	}
}

// TestExpiration applies the same absolute and idle cutoff to reads and writes, including legacy rows.
func TestExpiration(t *testing.T) {
	ctx := context.Background()
	db, store := openStore(t, filepath.Join(t.TempDir(), "sessions.db"), time.Hour)
	for _, col := range []string{"expires_at", "last_seen_at", "created_at"} {
		t.Run(col, func(t *testing.T) {
			row, refresh, err := store.Create(ctx, 7, time.Hour, gormsession.Client{})
			if err != nil {
				t.Fatal(err)
			}
			changes := map[string]any{col: time.Now().UTC().Add(-2 * time.Hour)}
			if col == "created_at" {
				changes["last_seen_at"] = nil
			}
			if err := db.Model(&row).Updates(changes).Error; err != nil {
				t.Fatal(err)
			}
			if _, err := store.Active(ctx, row.ID); !errors.Is(err, gormsession.ErrInactive) {
				t.Fatal("returned expired record")
			}
			if _, _, err := store.Rotate(ctx, refresh, time.Hour, gormsession.Client{}); !errors.Is(err, gormsession.ErrInactive) {
				t.Fatal("extended expired record")
			}
		})
	}
}

// TestFailures checks public denial, cancellation, and database errors independently.
func TestFailures(t *testing.T) {
	ctx := context.Background()
	db, store := openStore(t, filepath.Join(t.TempDir(), "sessions.db"), 0)
	client := gormsession.Client{}
	row, token, err := store.Create(ctx, 1, time.Hour, client)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Create(ctx, 0, time.Hour, client); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatal(err)
	}
	if _, _, err := store.Create(ctx, 1, 0, client); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatal(err)
	}
	if _, _, err := store.Rotate(ctx, session.RefreshToken{}, time.Hour, client); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatal(err)
	}
	if _, _, err := store.Rotate(ctx, token, 0, client); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatal(err)
	}
	if _, err := store.Renew(ctx, session.RefreshToken{}, time.Hour, client); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatal(err)
	}
	if _, err := store.Renew(ctx, token, 0, client); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatal(err)
	}
	if err := store.Revoke(ctx, 0, row.ID); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatal(err)
	}
	if err := store.Revoke(ctx, 1, ""); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatal(err)
	}
	signer, err := session.NewAccessTokens([]byte("test-key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Authenticate(ctx, signer, ""); !errors.Is(err, session.ErrInvalidAccess) {
		t.Fatal(err)
	}
	access, err := signer.Sign(session.Access{AccountID: 2, SessionID: row.ID, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Authenticate(ctx, signer, access); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	checkErrors(t, store, cancelled, token, context.Canceled)
	target := errors.New("connection unavailable")
	failed := gormsession.New(func() (*gorm.DB, error) { return nil, target }, 0)
	checkErrors(t, failed, ctx, token, target)
	if err := db.Migrator().DropTable(&gormsession.Record{}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Active(ctx, row.ID); err == nil || errors.Is(err, gormsession.ErrInactive) {
		t.Fatal("missing table must be an operational error")
	}
}

// checkErrors ensures session operations surface infrastructure failures to the caller.
func checkErrors(t *testing.T, store *gormsession.Store, ctx context.Context, token session.RefreshToken, want error) {
	t.Helper()
	_, _, create := store.Create(ctx, 1, time.Hour, gormsession.Client{})
	_, read := store.Active(ctx, token.SessionID())
	_, renew := store.Renew(ctx, token, time.Hour, gormsession.Client{})
	revoke := store.Revoke(ctx, 1, token.SessionID())
	for i, err := range []error{create, read, renew, revoke} {
		if !errors.Is(err, want) {
			t.Errorf("operation %d: %v", i, err)
		}
	}
}

// TestEntropyFailure prevents an incomplete credential from publishing session state.
func TestEntropyFailure(t *testing.T) {
	db, store := openStore(t, filepath.Join(t.TempDir(), "sessions.db"), 0)
	ctx := context.Background()
	row, token, err := store.Create(ctx, 1, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	original := rand.Reader
	t.Cleanup(func() { rand.Reader = original })
	for _, available := range []int{0, 24} {
		rand.Reader = bytes.NewReader(make([]byte, available))
		if _, _, err := store.Create(ctx, 1, time.Hour, gormsession.Client{}); !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
	}
	if _, _, err := store.Rotate(ctx, token, time.Hour, gormsession.Client{}); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	var count int64
	if err := db.Model(&gormsession.Record{}).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("session count %d: %v", count, err)
	}
	got, err := store.Active(ctx, row.ID)
	if err != nil || !token.Matches(got.RefreshTokenHash) {
		t.Fatal("rotation changed state on entropy failure")
	}
}

// TestRenewUnchangedRows checks MySQL's changed-row semantics without requiring a server in unit tests.
func TestRenewUnchangedRows(t *testing.T) {
	ctx := context.Background()
	db, store := openStore(t, filepath.Join(t.TempDir(), "sessions.db"), time.Hour)
	row, token, err := store.Create(ctx, 1, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Callback().Update().After("gorm:update").Register("test:unchanged", func(tx *gorm.DB) {
		tx.RowsAffected = 0
	}); err != nil {
		t.Fatal(err)
	}
	expires, err := store.Renew(ctx, token, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := store.Active(ctx, row.ID)
	if err != nil || !persisted.ExpiresAt.Equal(expires) {
		t.Fatalf("renewal expiry %v, persisted %v: %v", expires, persisted.ExpiresAt, err)
	}
	if _, _, err := store.Rotate(ctx, token, time.Hour, gormsession.Client{}); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("rotation accepted zero changed rows: %v", err)
	}
	if _, err := store.Renew(ctx, token, time.Hour, gormsession.Client{}); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("renewal accepted stale digest: %v", err)
	}
	failure := errors.New("eligibility read failed")
	if err := db.Callback().Query().Before("gorm:query").Register("test:read-failure", func(tx *gorm.DB) {
		tx.AddError(failure)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Renew(ctx, token, time.Hour, gormsession.Client{}); !errors.Is(err, failure) {
		t.Fatalf("renewal hid eligibility read error: %v", err)
	}
}

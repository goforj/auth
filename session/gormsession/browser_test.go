package gormsession_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
)

// browserFixture preserves the original Store fixture and applies the actual optional forward migration.
func browserFixture(t *testing.T, idle time.Duration) (*gorm.DB, *gormsession.BrowserStore, *gormsession.BrowserStore) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "browser.db")
	db, _ := openStore(t, path, idle)
	sql, err := os.ReadFile("../../authgorm/migrations/000004_browser_sessions.sqlite.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range strings.Split(string(sql), ";") {
		if strings.TrimSpace(statement) != "" {
			if err := db.Exec(statement).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	otherDB, _ := openStore(t, path, idle)
	return db, gormsession.NewBrowser(func() (*gorm.DB, error) { return db, nil }, idle), gormsession.NewBrowser(func() (*gorm.DB, error) { return otherDB, nil }, idle)
}

// TestBrowserCreateAtomic keeps an unusable browser credential out of both the database and the return value.
func TestBrowserCreateAtomic(t *testing.T) {
	db, store, _ := browserFixture(t, time.Hour)
	failure := errors.New("browser metadata unavailable")
	if err := db.Callback().Update().Before("gorm:update").Register("browser:metadata-failure", func(tx *gorm.DB) { tx.AddError(failure) }); err != nil {
		t.Fatal(err)
	}
	row, token, err := store.Create(context.Background(), 1, time.Hour, gormsession.Client{})
	if !errors.Is(err, failure) || token.Encode() != "" || row.ID != "" {
		t.Fatalf("published failed issuance: %v", err)
	}
	var count int64
	if err := db.Model(&gormsession.Record{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("partial session count %d: %v", count, err)
	}
}

// TestBrowserSlidingAndLegacy keeps recovery nonrotating until browser eligibility exceeds the minted lifetime.
func TestBrowserSlidingAndLegacy(t *testing.T) {
	db, store, _ := browserFixture(t, 10*time.Minute)
	ctx := context.Background()
	client := gormsession.Client{UserAgent: "browser", IPAddress: "127.0.0.1"}
	row, token, err := store.Create(ctx, 1, time.Hour, client)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := store.Recover(ctx, 1, token, time.Hour, client, false); err != nil || result.Refresh.Encode() != "" {
		t.Fatalf("early valid access unnecessarily rotated: %v", err)
	}
	result, err := store.Recover(ctx, 1, token, time.Hour, client, true)
	if err != nil || result.Refresh.Encode() != "" || result.Predecessor {
		t.Fatalf("early recovery rotated: %+v %v", result, err)
	}
	if err := db.Table("auth_sessions").Where("id = ?", row.ID).UpdateColumn("browser_refresh_expires_at", time.Now().UTC().Add(time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	result, err = store.Recover(ctx, 1, token, time.Hour, client, false)
	if err != nil || result.Refresh.Encode() == "" || result.BrowserExpiresAt.Before(time.Now().UTC().Add(9*time.Minute)) {
		t.Fatalf("valid access failed to extend browser lifetime: %+v %v", result, err)
	}
	if result.Record.ExpiresAt.Before(row.ExpiresAt) {
		t.Fatal("valid access shortened server lifetime")
	}
	legacy := gormsession.New(func() (*gorm.DB, error) { return db, nil }, time.Hour)
	old, oldToken, err := legacy.Create(ctx, 2, time.Hour, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&old).UpdateColumn("expires_at", time.Now().UTC().Add(4*time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Active(ctx, old.ID); err != nil {
		t.Fatalf("legacy row inactive before browser adoption: %v", err)
	}
	result, err = store.Recover(ctx, 2, oldToken, time.Hour, client, false)
	if err != nil || result.Refresh.Encode() == "" {
		t.Fatalf("unknown legacy cookie expiry was inferred instead of rotating: %v", err)
	}
	if _, err := store.Recover(ctx, 1, result.Refresh, time.Hour, client, false); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("cross-account cookie accepted: %v", err)
	}
}

// TestBrowserConcurrentRecovery uses committed predecessor proof across independent pools and no shared process cache.
func TestBrowserConcurrentRecovery(t *testing.T) {
	db, first, other := browserFixture(t, time.Hour)
	ctx := context.Background()
	client := gormsession.Client{UserAgent: "browser", IPAddress: "127.0.0.1"}
	_, original, err := gormsession.New(func() (*gorm.DB, error) { return db, nil }, 0).Create(ctx, 1, time.Hour, client)
	if err != nil {
		t.Fatal(err)
	}
	type response struct {
		result gormsession.BrowserRecovery
		err    error
	}
	start := make(chan struct{})
	results := make(chan response, 2)
	for _, store := range []*gormsession.BrowserStore{first, other} {
		go func(store *gormsession.BrowserStore) {
			<-start
			result, err := store.Recover(ctx, 1, original, time.Hour, client, true)
			results <- response{result, err}
		}(store)
	}
	close(start)
	var winner session.RefreshToken
	rotations, predecessors := 0, 0
	for i := 0; i < 2; i++ {
		response := <-results
		if response.err != nil {
			t.Fatal(response.err)
		}
		if response.result.Refresh.Encode() != "" {
			rotations++
			winner = response.result.Refresh
		}
		if response.result.Predecessor {
			predecessors++
			if response.result.Refresh.Encode() != "" {
				t.Fatal("predecessor response rewrote refresh")
			}
		}
	}
	if rotations != 1 || predecessors != 1 {
		t.Fatalf("rotations %d, predecessors %d", rotations, predecessors)
	}
	if _, _, err := other.Rotate(ctx, original, time.Hour, client); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("explicit refresh accepted predecessor: %v", err)
	}
	changed := gormsession.Client{UserAgent: "new agent", IPAddress: "127.0.0.2"}
	if _, err := gormsession.New(func() (*gorm.DB, error) { return db, nil }, 0).Renew(ctx, winner, time.Hour, changed); err != nil {
		t.Fatal(err)
	}
	if result, err := first.Recover(ctx, 1, original, time.Hour, client, false); err != nil || !result.Predecessor || result.Refresh.Encode() != "" {
		t.Fatalf("mutable client activity destroyed predecessor proof: %v", err)
	}
	if _, err := first.Recover(ctx, 1, original, time.Hour, changed, false); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("wrong predecessor browser accepted: %v", err)
	}
	if _, _, err := other.Rotate(ctx, winner, time.Hour, client); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Recover(ctx, 1, original, time.Hour, client, false); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("older-than-immediate predecessor accepted: %v", err)
	}
}

// TestBrowserIdleDisabled uses server eligibility when no idle cutoff exists and refuses revoked CAS writes.
func TestBrowserIdleDisabled(t *testing.T) {
	db, first, _ := browserFixture(t, 0)
	ctx := context.Background()
	row, token, err := first.Create(ctx, 1, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := first.Recover(ctx, 1, token, 2*time.Hour, gormsession.Client{}, false)
	if err != nil || result.Refresh.Encode() == "" || result.BrowserExpiresAt.Before(time.Now().UTC().Add(119*time.Minute)) {
		t.Fatalf("idle-disabled browser failed to slide: %v", err)
	}
	if err := db.Model(&row).Updates(map[string]any{"previous_refresh_valid_until": time.Now().UTC().Add(-time.Second)}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := first.Recover(ctx, 1, token, time.Hour, gormsession.Client{}, false); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("expired grace accepted: %v", err)
	}
	if err := db.Callback().Update().Before("gorm:update").Register("browser:revoke-before-cas", func(tx *gorm.DB) {
		if err := tx.Exec("UPDATE auth_sessions SET revoked_at = ? WHERE id = ?", time.Now().UTC(), row.ID).Error; err != nil {
			tx.AddError(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Recover(ctx, 1, result.Refresh, 3*time.Hour, gormsession.Client{}, true); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("revoked CAS published successor: %v", err)
	}
}

// TestBrowserFailures keeps input denials, entropy failures, and operational failures distinct without publishing credentials.
func TestBrowserFailures(t *testing.T) {
	ctx := context.Background()
	db, store, _ := browserFixture(t, 10*time.Minute)
	row, current, err := store.Create(ctx, 1, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("connection unavailable")
	failed := gormsession.NewBrowser(func() (*gorm.DB, error) { return nil, failure }, 0)
	if _, _, err := failed.Create(ctx, 1, time.Hour, gormsession.Client{}); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if _, _, err := failed.Rotate(ctx, current, time.Hour, gormsession.Client{}); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if _, err := failed.Recover(ctx, 1, current, time.Hour, gormsession.Client{}, true); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	for _, invalid := range []struct {
		id  int64
		ttl time.Duration
	}{{0, time.Hour}, {1, 0}} {
		if _, _, err := failed.Create(ctx, invalid.id, invalid.ttl, gormsession.Client{}); !errors.Is(err, gormsession.ErrInactive) {
			t.Fatalf("invalid create: %v", err)
		}
		if _, err := failed.Recover(ctx, invalid.id, current, invalid.ttl, gormsession.Client{}, true); !errors.Is(err, gormsession.ErrInactive) {
			t.Fatalf("invalid recover: %v", err)
		}
	}
	for _, token := range []session.RefreshToken{{}, current} {
		if _, _, err := failed.Rotate(ctx, token, 0, gormsession.Client{}); !errors.Is(err, gormsession.ErrInactive) {
			t.Fatalf("invalid rotate: %v", err)
		}
	}
	if _, err := store.Recover(ctx, 1, session.RefreshToken{}, time.Hour, gormsession.Client{}, true); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.Recover(cancelled, 1, current, time.Hour, gormsession.Client{}, true); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := db.Table("auth_sessions").Where("id = ?", row.ID).UpdateColumn("browser_refresh_expires_at", nil).Error; err != nil {
		t.Fatal(err)
	}
	original := rand.Reader
	t.Cleanup(func() { rand.Reader = original })
	rand.Reader = bytes.NewReader(nil)
	if _, token, err := store.Create(ctx, 1, time.Hour, gormsession.Client{}); !errors.Is(err, io.EOF) || token.Encode() != "" {
		t.Fatalf("create entropy failure: %v", err)
	}
	if token, _, err := store.Rotate(ctx, current, time.Hour, gormsession.Client{}); !errors.Is(err, io.EOF) || token.Encode() != "" {
		t.Fatalf("rotate entropy failure: %v", err)
	}
	if result, err := store.Recover(ctx, 1, current, time.Hour, gormsession.Client{}, true); !errors.Is(err, io.EOF) || result.Refresh.Encode() != "" {
		t.Fatalf("recover entropy failure: %v", err)
	}
	rand.Reader = original
	if err := db.Callback().Update().Before("gorm:update").Register("browser:write-failure", func(tx *gorm.DB) { tx.AddError(failure) }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Rotate(ctx, current, time.Hour, gormsession.Client{}); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if _, err := store.Recover(ctx, 1, current, time.Hour, gormsession.Client{}, true); !errors.Is(err, failure) {
		t.Fatal(err)
	}
}

// TestBrowserLegacyWriterMismatch rejects stale predecessor evidence after a direct ordinary-store rotation.
func TestBrowserLegacyWriterMismatch(t *testing.T) {
	db, browser, _ := browserFixture(t, time.Hour)
	ctx := context.Background()
	_, original, err := browser.Create(ctx, 1, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	next, _, err := browser.Rotate(ctx, original, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	current, _, err := gormsession.New(func() (*gorm.DB, error) { return db, nil }, 0).Rotate(ctx, next, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := browser.Recover(ctx, 1, original, time.Hour, gormsession.Client{}, true); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("older predecessor recovered after a legacy rotation: %v", err)
	}
	if result, err := browser.Recover(ctx, 1, current, time.Hour, gormsession.Client{}, false); err != nil || result.Refresh.Encode() == "" {
		t.Fatalf("current legacy writer credential could not establish its own browser marker: %v", err)
	}
}

// TestBrowserUnchangedRows accepts a current no-op renewal while refusing an initial marker that was not confirmed written.
func TestBrowserUnchangedRows(t *testing.T) {
	db, store, _ := browserFixture(t, 10*time.Minute)
	ctx := context.Background()
	_, token, err := store.Create(ctx, 1, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Callback().Update().After("gorm:update").Register("browser:unchanged", func(tx *gorm.DB) { tx.RowsAffected = 0 }); err != nil {
		t.Fatal(err)
	}
	if result, err := store.Recover(ctx, 1, token, time.Hour, gormsession.Client{}, true); err != nil || result.Refresh.Encode() != "" {
		t.Fatalf("unchanged current renewal failed: %v", err)
	}
	if row, token, err := store.Create(ctx, 2, time.Hour, gormsession.Client{}); !errors.Is(err, gormsession.ErrInactive) || row.ID != "" || token.Encode() != "" {
		t.Fatalf("unconfirmed marker published: %v", err)
	}
}

// TestBrowserCASLoserUsesCommittedPredecessor forces another pool to win after the browser state read but before its write.
func TestBrowserCASLoserUsesCommittedPredecessor(t *testing.T) {
	db, first, other := browserFixture(t, 10*time.Minute)
	ctx := context.Background()
	client := gormsession.Client{UserAgent: "browser", IPAddress: "127.0.0.1"}
	row, original, err := first.Create(ctx, 1, time.Hour, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Table("auth_sessions").Where("id = ?", row.ID).UpdateColumn("browser_refresh_expires_at", time.Now().UTC()).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Callback().Update().Before("gorm:update").Register("browser:competing-winner", func(tx *gorm.DB) {
		if _, _, err := other.Rotate(ctx, original, time.Hour, client); err != nil {
			tx.AddError(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	result, err := first.Recover(ctx, 1, original, time.Hour, client, true)
	if err != nil || !result.Predecessor || result.Refresh.Encode() != "" {
		t.Fatalf("losing response did not use committed predecessor proof: %v", err)
	}
}

// TestBrowserRotationDuringRead accepts a committed predecessor when another replica
// rotates after the request starts and before its first database read returns.
func TestBrowserRotationDuringRead(t *testing.T) {
	db, first, peer := browserFixture(t, time.Hour)
	ctx := context.Background()
	client := gormsession.Client{UserAgent: "browser", IPAddress: "127.0.0.1"}
	_, old, err := peer.Create(ctx, 1, time.Hour, client)
	if err != nil {
		t.Fatal(err)
	}
	const callback = "test:rotate_before_observed_read"
	if err := db.Callback().Query().Before("gorm:query").Register(callback, func(tx *gorm.DB) {
		if _, _, err := peer.Rotate(ctx, old, time.Hour, client); err != nil {
			tx.AddError(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Callback().Query().Remove(callback) })
	result, err := first.Recover(ctx, 1, old, time.Hour, client, true)
	if err != nil || !result.Predecessor || result.Refresh.SessionID() != "" {
		t.Fatalf("in-flight recovery did not preserve winning cookie: %v", err)
	}
}

// TestAuthenticateRefreshBeforeActivity permits only a verified current credential or
// the explicitly allowed immediate predecessor to select the account for a protected request.
func TestAuthenticateRefreshBeforeActivity(t *testing.T) {
	ctx := context.Background()
	_, browser, peer := browserFixture(t, time.Hour)
	client := gormsession.Client{UserAgent: "verified browser", IPAddress: "127.0.0.1"}
	record, original, err := browser.Create(ctx, 1, time.Hour, client)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := peer.AuthenticateRefresh(ctx, original, client, false); err != nil || got.UserID != record.UserID {
		t.Fatalf("current proof: %v", err)
	}
	if _, _, err := browser.Rotate(ctx, original, time.Hour, client); err != nil {
		t.Fatal(err)
	}
	if got, err := peer.AuthenticateRefresh(ctx, original, client, true); err != nil || got.ID != record.ID {
		t.Fatalf("parallel proof: %v", err)
	}
	different, err := session.NewRefreshToken(record.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []struct {
		token   session.RefreshToken
		client  gormsession.Client
		recover bool
	}{
		{session.RefreshToken{}, client, true}, {different, client, true}, {original, client, false}, {original, gormsession.Client{}, true},
	} {
		if got, err := peer.AuthenticateRefresh(ctx, input.token, input.client, input.recover); !errors.Is(err, gormsession.ErrInactive) || got.UserID != 0 {
			t.Fatalf("unverified account returned: %v", err)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := browser.AuthenticateRefresh(cancelled, original, client, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("lost cancellation: %v", err)
	}
	unavailable := errors.New("storage unavailable")
	broken := gormsession.NewBrowser(func() (*gorm.DB, error) { return nil, unavailable }, time.Hour)
	if _, err := broken.AuthenticateRefresh(ctx, original, client, true); !errors.Is(err, unavailable) {
		t.Fatalf("lost storage error: %v", err)
	}
}

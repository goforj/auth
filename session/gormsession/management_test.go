package gormsession_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
)

// TestAccountManagement verifies account isolation, the idle boundary, retry behavior, and retention.
func TestAccountManagement(t *testing.T) {
	ctx := context.Background()
	db, store := openStore(t, filepath.Join(t.TempDir(), "management.db"), time.Hour)
	now := time.Now().UTC().Truncate(time.Second)
	old := now.Add(-time.Hour)
	for _, row := range []gormsession.Record{
		{ID: "old", UserID: 1, CreatedAt: old, LastSeenAt: &now, ExpiresAt: now.Add(time.Hour)},
		{ID: "current", UserID: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: "idle", UserID: 1, CreatedAt: old, ExpiresAt: now.Add(time.Hour)},
		{ID: "expired", UserID: 1, CreatedAt: old, ExpiresAt: now},
		{ID: "revoked", UserID: 1, RevokedAt: &old, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: "peer", UserID: 2, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
	} {
		if err := db.Create(&row).Error; err != nil {
			t.Fatal(err)
		}
	}
	rows, err := store.ActiveForAccount(ctx, 1, now)
	if err != nil || len(rows) != 2 || rows[0].ID != "current" || rows[1].ID != "old" {
		t.Fatalf("active sessions = %+v, error = %v", rows, err)
	}
	if err := store.RevokeForAccount(ctx, 1, "current", now); err != nil {
		t.Fatal(err)
	}
	rows, err = store.ActiveForAccount(ctx, 1, now)
	if err != nil || len(rows) != 1 || rows[0].ID != "current" {
		t.Fatalf("kept sessions = %+v, error = %v", rows, err)
	}
	if err := store.RevokeForAccount(ctx, 1, "", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]time.Time{"current": now.Add(time.Second), "old": now, "idle": now, "revoked": old} {
		var row gormsession.Record
		if err := db.First(&row, "id = ?", id).Error; err != nil || row.RevokedAt == nil || !row.RevokedAt.Equal(want) {
			t.Fatalf("revocation of %s = %v, want %v, error = %v", id, row.RevokedAt, want, err)
		}
	}
	if removed, err := store.DeleteExpired(ctx, now); err != nil || removed != 1 {
		t.Fatalf("removed = %d, error = %v", removed, err)
	}
	if removed, err := store.DeleteExpired(ctx, now); err != nil || removed != 0 {
		t.Fatalf("repeat cleanup removed = %d, error = %v", removed, err)
	}
	rows, err = store.ActiveForAccount(ctx, 2, now)
	if err != nil || len(rows) != 1 || rows[0].ID != "peer" {
		t.Fatalf("other account sessions = %+v, error = %v", rows, err)
	}
}

// TestManagementFailures distinguishes invalid owners from failures opening and using the database.
func TestManagementFailures(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	offline := errors.New("offline")
	store := gormsession.New(func() (*gorm.DB, error) { return nil, offline }, 0)
	for _, id := range []int64{0, 1} {
		want := offline
		if id == 0 {
			want = gormsession.ErrInactive
		}
		_, err := store.ActiveForAccount(ctx, id, now)
		if !errors.Is(err, want) || !errors.Is(store.RevokeForAccount(ctx, id, "", now), want) {
			t.Fatalf("unexpected outcome for account %d", id)
		}
	}
	if _, err := store.DeleteExpired(ctx, now); !errors.Is(err, offline) {
		t.Fatal(err)
	}
	_, store = openStore(t, filepath.Join(t.TempDir(), "management.db"), 0)
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	_, listErr := store.ActiveForAccount(ctx, 1, now)
	_, deleteErr := store.DeleteExpired(ctx, now)
	for _, err := range []error{listErr, deleteErr, store.RevokeForAccount(ctx, 1, "", now)} {
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
}

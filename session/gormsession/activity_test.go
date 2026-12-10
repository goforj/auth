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

// TestTouchGuardsOwnershipAndEligibility keeps activity from reviving revoked, idle, or absolutely expired sessions.
func TestTouchGuardsOwnershipAndEligibility(t *testing.T) {
	db, store := openStore(t, filepath.Join(t.TempDir(), "activity.db"), 10*time.Minute)
	ctx := context.Background()
	for _, state := range []string{"live", "wrong owner", "idle", "expired", "revoked"} {
		t.Run(state, func(t *testing.T) {
			row, _, err := store.Create(ctx, 1, time.Hour, gormsession.Client{})
			if err != nil {
				t.Fatal(err)
			}
			changes := map[string]any{}
			switch state {
			case "idle":
				changes["last_seen_at"] = time.Now().UTC().Add(-time.Hour)
			case "expired":
				changes["expires_at"] = time.Now().UTC().Add(-time.Hour)
			case "revoked":
				changes["revoked_at"] = time.Now().UTC()
			}
			if len(changes) > 0 {
				if err := db.Model(&row).Updates(changes).Error; err != nil {
					t.Fatal(err)
				}
			}
			owner := int64(1)
			if state == "wrong owner" {
				owner = 2
			}
			at, err := store.Touch(ctx, owner, row.ID)
			if state == "live" {
				if err != nil || at.IsZero() {
					t.Fatal(err)
				}
			} else if !errors.Is(err, gormsession.ErrInactive) || !at.IsZero() {
				t.Fatalf("ineligible activity accepted: %v", err)
			}
		})
	}
}

// TestTouchOperationalFailures keeps no-op timestamps, cancellation and unavailable storage distinct from denials.
func TestTouchOperationalFailures(t *testing.T) {
	db, store := openStore(t, filepath.Join(t.TempDir(), "activity-failures.db"), time.Hour)
	ctx := context.Background()
	row, _, err := store.Create(ctx, 1, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Callback().Update().After("gorm:update").Register("activity:unchanged", func(tx *gorm.DB) { tx.RowsAffected = 0 }); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Touch(ctx, 1, row.ID); err != nil {
		t.Fatalf("unchanged live activity denied: %v", err)
	}
	failure := errors.New("activity read unavailable")
	if err := db.Callback().Query().Before("gorm:query").Register("activity:read-failure", func(tx *gorm.DB) { tx.AddError(failure) }); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Touch(ctx, 1, row.ID); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.Touch(cancelled, 1, row.ID); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	failed := gormsession.New(func() (*gorm.DB, error) { return nil, failure }, 0)
	if _, err := failed.Touch(ctx, 1, row.ID); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if _, err := failed.Touch(ctx, 0, row.ID); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatal(err)
	}
	if _, err := failed.Touch(ctx, 1, ""); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatal(err)
	}
}

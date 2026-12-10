package authgorm_test

import (
	"context"
	"testing"
	"time"

	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
)

// TestBrowserShortIdleCountsEachVerifiedRequest models sub-TTL gaps that exceed the original stored deadline together.
func TestBrowserShortIdleCountsEachVerifiedRequest(t *testing.T) {
	db, signer, _, row, _, access := browserAuthenticationFixture(t)
	ctx := context.Background()
	idle := time.Minute
	initialSeen := time.Now().UTC().Add(-2 * idle / 5)
	if err := db.Model(&row).UpdateColumn("last_seen_at", initialSeen).Error; err != nil {
		t.Fatal(err)
	}
	browser := authgorm.NewBrowserAuthentication(func() (*gorm.DB, error) { return db, nil }, authgorm.DefaultBrowserAccounts(db), signer, authgorm.BrowserPolicy{IdleTTL: idle})
	if _, err := browser.Authenticate(ctx, access, "", session.Client{}); err != nil {
		t.Fatalf("first sub-TTL request: %v", err)
	}
	var afterFirst gormsession.Record
	if err := db.First(&afterFirst, "id = ?", row.ID).Error; err != nil {
		t.Fatal(err)
	}
	// Age persisted state instead of sleeping: the second request is 0.75 TTL after the first.
	// Without the first activity write it is 1.15 TTL after the original persisted activity and wrongly denied.
	if err := db.Model(&row).UpdateColumn("last_seen_at", afterFirst.LastSeenAt.Add(-3*idle/4)).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := browser.Authenticate(ctx, access, "", session.Client{}); err != nil {
		t.Fatalf("second request arrived within its idle window but was denied: %v", err)
	}
	var afterSecond gormsession.Record
	if err := db.First(&afterSecond, "id = ?", row.ID).Error; err != nil {
		t.Fatal(err)
	}
	if afterSecond.LastSeenAt == nil || afterSecond.LastSeenAt.Before(time.Now().UTC().Add(-time.Second)) {
		t.Fatal("short-idle request did not persist current activity")
	}
}

// TestBrowserConventionalIdleRetainsWriteBound preserves the normal five-minute write cadence for longer idle windows.
func TestBrowserConventionalIdleRetainsWriteBound(t *testing.T) {
	db, signer, _, row, _, access := browserAuthenticationFixture(t)
	seen := time.Now().UTC().Add(-4 * time.Minute)
	if err := db.Model(&row).UpdateColumn("last_seen_at", seen).Error; err != nil {
		t.Fatal(err)
	}
	writes := 0
	if err := db.Callback().Update().Before("gorm:update").Register("browser:count-session-activity", func(tx *gorm.DB) {
		if tx.Statement.Table == "auth_sessions" {
			writes++
		}
	}); err != nil {
		t.Fatal(err)
	}
	browser := authgorm.NewBrowserAuthentication(func() (*gorm.DB, error) { return db, nil }, authgorm.DefaultBrowserAccounts(db), signer, authgorm.BrowserPolicy{IdleTTL: 2 * time.Hour})
	if _, err := browser.Authenticate(context.Background(), access, "", session.Client{}); err != nil {
		t.Fatal(err)
	}
	if writes != 0 {
		t.Fatalf("conventional fresh session activity writes = %d, want zero", writes)
	}
}

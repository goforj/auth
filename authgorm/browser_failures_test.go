package authgorm_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
)

// browserVerifyFailure makes configuration failure distinct from an invalid bearer credential.
type browserVerifyFailure struct {
	*session.AccessTokens
	failure error
}

// Verify exposes operational signer errors without admitting refresh fallback.
func (signer browserVerifyFailure) Verify(string) (session.Access, error) {
	return session.Access{}, signer.failure
}

// TestBrowserInitialOperationalErrors prevents outages from being disguised as invalid credentials or refresh fallback.
func TestBrowserInitialOperationalErrors(t *testing.T) {
	db, signer, _, _, refresh, access := browserAuthenticationFixture(t)
	failure := errors.New("authoritative dependency unavailable")
	accounts := authgorm.DefaultBrowserAccounts(db)
	failed := authgorm.NewBrowserAuthentication(func() (*gorm.DB, error) { return nil, failure }, accounts, signer, authgorm.BrowserPolicy{})
	for _, presented := range []string{access, ""} {
		if result, err := failed.Authenticate(context.Background(), presented, refresh.Encode(), gormsession.Client{}); !errors.Is(err, failure) || result.Tokens != nil {
			t.Fatalf("storage failure lost: %v", err)
		}
	}
	failed = authgorm.NewBrowserAuthentication(func() (*gorm.DB, error) { return db, nil }, accounts, browserVerifyFailure{signer, failure}, authgorm.BrowserPolicy{})
	if _, err := failed.Authenticate(context.Background(), access, refresh.Encode(), gormsession.Client{}); !errors.Is(err, failure) {
		t.Fatalf("signer configuration allowed fallback: %v", err)
	}
}

// TestBrowserDueActivityAndBestEffortAccountTouch preserves durable session activity without requiring profile bookkeeping.
func TestBrowserDueActivityAndBestEffortAccountTouch(t *testing.T) {
	db, signer, _, row, _, access := browserAuthenticationFixture(t)
	if err := db.Model(&row).UpdateColumn("last_seen_at", time.Now().UTC().Add(-90*time.Second)).Error; err != nil {
		t.Fatal(err)
	}
	base := authgorm.DefaultBrowserAccounts(db)
	accounts := browserAccountHooks{BrowserAccounts: base, profile: base.Profile, touch: func(context.Context, int64, time.Time) error {
		return errors.New("nonessential profile activity unavailable")
	}}
	browser := authgorm.NewBrowserAuthentication(func() (*gorm.DB, error) { return db, nil }, accounts, signer, authgorm.BrowserPolicy{IdleTTL: 2 * time.Minute})
	if result, err := browser.Authenticate(context.Background(), access, "", gormsession.Client{}); err != nil || result.Tokens != nil || result.Principal.SessionID != row.ID {
		t.Fatalf("valid access required nonessential account bookkeeping: %v", err)
	}
	var after gormsession.Record
	if err := db.First(&after, "id = ?", row.ID).Error; err != nil || after.LastSeenAt.Before(time.Now().Add(-time.Second)) {
		t.Fatal("due session activity was not durably extended")
	}
}

// TestBrowserValidAccessMaintenance covers legacy markers, bad refreshes, and current-subject changes observed after access proof.
func TestBrowserValidAccessMaintenance(t *testing.T) {
	for _, kind := range []string{"legacy", "bad refresh", "owner changed", "revoked", "write failure", "sign failure"} {
		t.Run(kind, func(t *testing.T) {
			db, signer, _, row, refresh, access := browserAuthenticationFixture(t)
			base := authgorm.DefaultBrowserAccounts(db)
			accounts := browserAccountHooks{BrowserAccounts: base, touch: base.Touch, profile: base.Profile}
			var credentials authgorm.AccessCredentials = signer
			failure := errors.New("browser maintenance unavailable")
			if kind == "legacy" || kind == "write failure" {
				if err := db.Model(&row).UpdateColumn("browser_refresh_expires_at", nil).Error; err != nil {
					t.Fatal(err)
				}
			}
			if kind == "bad refresh" {
				var err error
				refresh, err = session.NewRefreshToken(row.ID)
				if err != nil {
					t.Fatal(err)
				}
			}
			if kind == "owner changed" || kind == "revoked" {
				accounts.profile = func(ctx context.Context, id int64) (authgorm.BrowserAccount[authgorm.BrowserProfile], error) {
					changes := map[string]any{"user_id": int64(2)}
					if kind == "revoked" {
						changes = map[string]any{"revoked_at": time.Now().UTC()}
					}
					if err := db.Model(&row).Updates(changes).Error; err != nil {
						return authgorm.BrowserAccount[authgorm.BrowserProfile]{}, err
					}
					return base.Profile(ctx, id)
				}
			}
			if kind == "write failure" {
				if err := db.Callback().Update().Before("gorm:update").Register("browser:transition-error", func(tx *gorm.DB) {
					if tx.Statement.Table == "auth_sessions" {
						tx.AddError(failure)
					}
				}); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "sign failure" {
				credentials = browserSignerFailure{signer, failure}
			}
			browser := authgorm.NewBrowserAuthentication(func() (*gorm.DB, error) { return db, nil }, accounts, credentials, authgorm.BrowserPolicy{SessionTTL: time.Hour, IdleTTL: 10 * time.Minute})
			result, err := browser.Authenticate(context.Background(), access, refresh.Encode(), gormsession.Client{UserAgent: "browser", IPAddress: "127.0.0.1"})
			switch kind {
			case "legacy":
				if err != nil || result.Tokens == nil || result.Tokens.RefreshToken == "" || result.Tokens.RefreshToken == refresh.Encode() {
					t.Fatalf("legacy cookie was not upgraded through a real successor: %v", err)
				}
			case "bad refresh":
				if err != nil || result.Tokens != nil || result.Principal.SessionID != row.ID {
					t.Fatalf("bad auxiliary refresh defeated current access: %v", err)
				}
			case "owner changed", "revoked":
				if !errors.Is(err, authgorm.ErrBrowserUnauthorized) || result.Tokens != nil {
					t.Fatalf("observed session loss was masked: %v", err)
				}
			default:
				if !errors.Is(err, failure) || result.Tokens != nil {
					t.Fatalf("maintenance failure was not retryable: %v", err)
				}
			}
		})
	}
}

// TestBrowserRefreshTransitionFailures ensures post-proof revocation remains a denial for both refresh paths.
func TestBrowserRefreshTransitionFailures(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		db, signer, _, row, refresh, _ := browserAuthenticationFixture(t)
		base := authgorm.DefaultBrowserAccounts(db)
		accounts := browserAccountHooks{BrowserAccounts: base, profile: base.Profile, touch: func(ctx context.Context, _ int64, _ time.Time) error {
			return db.WithContext(ctx).Model(&row).UpdateColumn("revoked_at", time.Now().UTC()).Error
		}}
		browser := authgorm.NewBrowserAuthentication(func() (*gorm.DB, error) { return db, nil }, accounts, signer, authgorm.BrowserPolicy{})
		var result authgorm.BrowserResult[authgorm.BrowserProfile]
		var err error
		if explicit {
			result, err = browser.Refresh(context.Background(), refresh.Encode(), gormsession.Client{})
		} else {
			result, err = browser.Authenticate(context.Background(), "", refresh.Encode(), gormsession.Client{})
		}
		if !errors.Is(err, authgorm.ErrBrowserUnauthorized) || result.Tokens != nil {
			t.Fatalf("post-proof revocation consumed credential: %v", err)
		}
	}
}

// TestBrowserFallbackLegacySuccess upgrades an unknown legacy browser expiry when access has already expired.
func TestBrowserFallbackLegacySuccess(t *testing.T) {
	db, _, browser, row, refresh, _ := browserAuthenticationFixture(t)
	if err := db.Model(&row).UpdateColumn("browser_refresh_expires_at", nil).Error; err != nil {
		t.Fatal(err)
	}
	result, err := browser.Authenticate(context.Background(), "", refresh.Encode(), gormsession.Client{UserAgent: "browser", IPAddress: "127.0.0.1"})
	if err != nil || result.Tokens == nil || result.Tokens.RefreshToken == "" {
		t.Fatalf("fallback did not establish legacy browser expiry: %v", err)
	}
}

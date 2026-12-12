package authgorm_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/authgorm/accounttest"
	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
)

// browserAuthenticationFixture provides a real stock schema and browser migration owned by this test.
func browserAuthenticationFixture(t *testing.T) (*gorm.DB, *session.AccessTokens, *authgorm.BrowserAuthentication[authgorm.BrowserProfile], gormsession.Record, session.RefreshToken, string) {
	t.Helper()
	db := stockAccountContract(t, accounttest.Seed{Active: true}).DB
	input, err := os.ReadFile("migrations/000004_browser_sessions.sqlite.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range strings.Split(string(input), ";") {
		if strings.TrimSpace(statement) != "" {
			if err := db.Exec(statement).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	signer, err := session.NewAccessTokens([]byte("test-browser-authentication"))
	if err != nil {
		t.Fatal(err)
	}
	policy := authgorm.BrowserPolicy{AccessTTL: time.Minute, SessionTTL: time.Hour, IdleTTL: 10 * time.Minute}
	row, refresh, err := gormsession.NewBrowser(func() (*gorm.DB, error) { return db, nil }, policy.IdleTTL).Create(context.Background(), 1, time.Hour, gormsession.Client{UserAgent: "browser", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	access, err := signer.Sign(session.Access{AccountID: 1, SessionID: row.ID, ExpiresAt: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	return db, signer, authgorm.NewBrowserAuthentication(func() (*gorm.DB, error) { return db, nil }, authgorm.DefaultBrowserAccounts(db), signer, policy), row, refresh, access
}

// TestBrowserAuthenticationStandalone uses the same service for access, recovery, explicit rotation, and verified context.
func TestBrowserAuthenticationStandalone(t *testing.T) {
	db, _, browser, row, refresh, access := browserAuthenticationFixture(t)
	ctx := context.Background()
	client := gormsession.Client{UserAgent: "browser", IPAddress: "127.0.0.1"}
	result, err := browser.Authenticate(ctx, access, refresh.Encode(), client)
	if err != nil || result.UsedRefresh || result.IssuedTokens() != nil || result.PublicProfile().Username != "alice" {
		t.Fatalf("access authentication: %v", err)
	}
	if principal, ok := auth.FromContext(result.Context(ctx)); !ok || principal.AccountID != 1 || principal.SessionID != row.ID {
		t.Fatal("result did not bind its verified subject")
	}
	result, err = browser.Authenticate(ctx, "expired-access", refresh.Encode(), client)
	if err != nil || !result.UsedRefresh || result.IssuedTokens() != result.Tokens || result.Tokens == nil || result.Tokens.AccessToken == "" || result.Tokens.RefreshToken != "" {
		t.Fatalf("nonrotating recovery: %v", err)
	}
	rotated, err := browser.Refresh(ctx, refresh.Encode(), client)
	if err != nil || rotated.Tokens == nil || rotated.Tokens.RefreshToken == "" || rotated.Tokens.RefreshToken == refresh.Encode() {
		t.Fatalf("strict refresh: %v", err)
	}
	stale, err := browser.Authenticate(ctx, "", refresh.Encode(), client)
	if err != nil || stale.Tokens == nil || stale.Tokens.RefreshToken != "" {
		t.Fatalf("predecessor access recovery: %v", err)
	}
	if _, err := browser.Refresh(ctx, refresh.Encode(), client); !errors.Is(err, authgorm.ErrBrowserUnauthorized) {
		t.Fatalf("explicit endpoint accepted predecessor: %v", err)
	}
	if err := gormsession.New(func() (*gorm.DB, error) { return db, nil }, 0).Revoke(ctx, 1, row.ID); err != nil {
		t.Fatal(err)
	}
	if result, err := browser.Authenticate(ctx, rotated.Tokens.AccessToken, rotated.Tokens.RefreshToken, client); !errors.Is(err, authgorm.ErrBrowserUnauthorized) || result.Tokens != nil || result.Principal.AccountID != 0 {
		t.Fatalf("revoked session authorized: %v", err)
	}
}

// browserAccountHooks injects authoritative account changes and operational failures around real view operations.
type browserAccountHooks struct {
	authgorm.BrowserAccounts[authgorm.BrowserProfile]
	profile func(context.Context, int64) (authgorm.BrowserAccount[authgorm.BrowserProfile], error)
	touch   func(context.Context, int64, time.Time) error
}

// Profile keeps the credential proof before any account callback observable in tests.
func (accounts browserAccountHooks) Profile(ctx context.Context, id int64) (authgorm.BrowserAccount[authgorm.BrowserProfile], error) {
	return accounts.profile(ctx, id)
}

// Touch exposes required-versus-best-effort activity outcomes without changing the SQL adapter.
func (accounts browserAccountHooks) Touch(ctx context.Context, id int64, at time.Time) error {
	return accounts.touch(ctx, id, at)
}

// browserSignerFailure proves signing configuration is evaluated before a CAS credential transition.
type browserSignerFailure struct {
	*session.AccessTokens
	failure error
}

// Sign preserves verification but simulates a retryable signing failure for newly issued credentials.
func (signer browserSignerFailure) Sign(session.Access) (string, error) { return "", signer.failure }

// TestBrowserProofBeforeProfile prevents invalid refreshes from loading profiles or recording account activity.
func TestBrowserProofBeforeProfile(t *testing.T) {
	db, signer, _, row, _, access := browserAuthenticationFixture(t)
	reads, touches := 0, 0
	base := authgorm.DefaultBrowserAccounts(db)
	accounts := browserAccountHooks{BrowserAccounts: base,
		profile: func(ctx context.Context, id int64) (authgorm.BrowserAccount[authgorm.BrowserProfile], error) {
			reads++
			return base.Profile(ctx, id)
		},
		touch: func(ctx context.Context, id int64, at time.Time) error { touches++; return base.Touch(ctx, id, at) },
	}
	browser := authgorm.NewBrowserAuthentication(func() (*gorm.DB, error) { return db, nil }, accounts, signer, authgorm.BrowserPolicy{})
	for _, encoded := range []string{"", "malformed", row.ID + "." + strings.Repeat("A", 43)} {
		if _, err := browser.Authenticate(context.Background(), "", encoded, gormsession.Client{}); !errors.Is(err, authgorm.ErrBrowserUnauthorized) {
			t.Fatal(err)
		}
	}
	if reads != 0 || touches != 0 {
		t.Fatal("unproven refresh reached account state")
	}
	other, secret, err := gormsession.NewBrowser(func() (*gorm.DB, error) { return db, nil }, 0).Create(context.Background(), 2, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := browser.Authenticate(context.Background(), access, secret.Encode(), gormsession.Client{})
	if err != nil || result.Principal.AccountID != 1 || result.Tokens != nil {
		t.Fatalf("other session changed verified subject: %v", err)
	}
	var persisted gormsession.Record
	if err := db.First(&persisted, "id = ?", other.ID).Error; err != nil || persisted.RefreshTokenHash != secret.Digest() {
		t.Fatal("valid access rotated another session's refresh")
	}
}

// TestBrowserActivityCannotReviveIdleExpiry expires the session after its access proof but before due activity persistence.
func TestBrowserActivityCannotReviveIdleExpiry(t *testing.T) {
	db, signer, _, row, refresh, access := browserAuthenticationFixture(t)
	base := authgorm.DefaultBrowserAccounts(db)
	accounts := browserAccountHooks{BrowserAccounts: base, touch: base.Touch,
		profile: func(ctx context.Context, id int64) (authgorm.BrowserAccount[authgorm.BrowserProfile], error) {
			if err := db.Model(&gormsession.Record{}).Where("id = ?", row.ID).UpdateColumn("last_seen_at", time.Now().UTC().Add(-time.Hour)).Error; err != nil {
				return authgorm.BrowserAccount[authgorm.BrowserProfile]{}, err
			}
			return base.Profile(ctx, id)
		},
	}
	if err := db.Model(&gormsession.Record{}).Where("id = ?", row.ID).UpdateColumn("last_seen_at", time.Now().UTC().Add(-6*time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	browser := authgorm.NewBrowserAuthentication(func() (*gorm.DB, error) { return db, nil }, accounts, signer, authgorm.BrowserPolicy{IdleTTL: 10 * time.Minute})
	result, err := browser.Authenticate(context.Background(), access, refresh.Encode(), gormsession.Client{})
	if !errors.Is(err, authgorm.ErrBrowserUnauthorized) || result.Tokens != nil {
		t.Fatalf("idle-expired row revived: %v", err)
	}
	var persisted gormsession.Record
	if err := db.First(&persisted, "id = ?", row.ID).Error; err != nil || !persisted.LastSeenAt.Before(time.Now().UTC().Add(-50*time.Minute)) {
		t.Fatal("denied activity extended the idle cutoff")
	}
}

// TestBrowserRequiredActivityAndSigningFailures preserves current credentials for a safe retry.
func TestBrowserRequiredActivityAndSigningFailures(t *testing.T) {
	for _, kind := range []string{"account activity", "signing"} {
		t.Run(kind, func(t *testing.T) {
			db, signer, _, row, refresh, _ := browserAuthenticationFixture(t)
			failure := errors.New("retryable browser failure")
			base := authgorm.DefaultBrowserAccounts(db)
			accounts := browserAccountHooks{BrowserAccounts: base, profile: base.Profile, touch: base.Touch}
			var signing authgorm.AccessCredentials = signer
			if kind == "account activity" {
				accounts.touch = func(context.Context, int64, time.Time) error { return failure }
			} else {
				signing = browserSignerFailure{signer, failure}
			}
			browser := authgorm.NewBrowserAuthentication(func() (*gorm.DB, error) { return db, nil }, accounts, signing, authgorm.BrowserPolicy{})
			if result, err := browser.Refresh(context.Background(), refresh.Encode(), gormsession.Client{}); !errors.Is(err, failure) || result.Tokens != nil {
				t.Fatalf("operational failure was hidden: %v", err)
			}
			var persisted gormsession.Record
			if err := db.First(&persisted, "id = ?", row.ID).Error; err != nil || persisted.RefreshTokenHash != refresh.Digest() {
				t.Fatal("failed refresh consumed its credential")
			}
		})
	}
}

// TestBrowserAccountOutcomes keeps absence, ineligibility, mapping errors and infrastructure failure separate.
func TestBrowserAccountOutcomes(t *testing.T) {
	for _, kind := range []string{"missing", "inactive", "wrong ID", "database"} {
		t.Run(kind, func(t *testing.T) {
			db, signer, _, _, refresh, access := browserAuthenticationFixture(t)
			failure := errors.New("account backend unavailable")
			base := authgorm.DefaultBrowserAccounts(db)
			accounts := browserAccountHooks{BrowserAccounts: base, touch: base.Touch,
				profile: func(ctx context.Context, id int64) (authgorm.BrowserAccount[authgorm.BrowserProfile], error) {
					if kind == "missing" {
						return authgorm.BrowserAccount[authgorm.BrowserProfile]{}, gorm.ErrRecordNotFound
					}
					if kind == "database" {
						return authgorm.BrowserAccount[authgorm.BrowserProfile]{}, failure
					}
					row, err := base.Profile(ctx, id)
					if kind == "inactive" {
						row.Active = false
					}
					if kind == "wrong ID" {
						row.ID++
					}
					return row, err
				},
			}
			browser := authgorm.NewBrowserAuthentication(func() (*gorm.DB, error) { return db, nil }, accounts, signer, authgorm.BrowserPolicy{})
			want := authgorm.ErrBrowserUnauthorized
			if kind == "database" {
				want = failure
			}
			for _, presented := range []string{access, ""} {
				if result, err := browser.Authenticate(context.Background(), presented, refresh.Encode(), gormsession.Client{}); !errors.Is(err, want) || result.Principal.AccountID != 0 || result.Tokens != nil {
					t.Fatalf("account outcome changed: %v", err)
				}
			}
		})
	}
}

// TestBrowserSigningKeyRotation distinguishes losing access verification from revoking the stored session.
func TestBrowserSigningKeyRotation(t *testing.T) {
	db, old, _, row, refresh, access := browserAuthenticationFixture(t)
	if _, err := session.NewAccessTokens(nil); err == nil {
		t.Fatal("empty signing key accepted")
	}
	next, err := session.NewAccessTokens([]byte("next-key-for-browser-rotation-test"))
	if err != nil {
		t.Fatal(err)
	}
	open := func() (*gorm.DB, error) { return db, nil }
	browser := authgorm.NewBrowserAuthentication(open, authgorm.DefaultBrowserAccounts(db), next, authgorm.BrowserPolicy{})
	client := session.Client{UserAgent: "browser", IPAddress: "127.0.0.1"}
	if _, err := browser.Authenticate(t.Context(), access, "", client); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("old access accepted without refresh: %v", err)
	}
	recovered, err := browser.Authenticate(t.Context(), access, refresh.Encode(), client)
	if err != nil || !recovered.UsedRefresh || recovered.Tokens == nil || recovered.Principal.SessionID != row.ID {
		t.Fatalf("rotation did not preserve stored session: %v", err)
	}
	if _, err := old.Verify(recovered.Tokens.AccessToken); !errors.Is(err, session.ErrInvalidAccess) {
		t.Fatalf("old key verified new access: %v", err)
	}
	if _, err := next.Verify(recovered.Tokens.AccessToken); err != nil {
		t.Fatal(err)
	}
	outage := errors.New("test database unavailable")
	offline := authgorm.NewBrowserAuthentication(func() (*gorm.DB, error) { return nil, outage }, authgorm.DefaultBrowserAccounts(db), next, authgorm.BrowserPolicy{})
	result, err := offline.Authenticate(t.Context(), recovered.Tokens.AccessToken, refresh.Encode(), client)
	if !errors.Is(err, outage) || result.UsedRefresh || result.Tokens != nil || result.Principal.AccountID != 0 {
		t.Fatalf("database outage leaked a result or fell back to refresh: %v", err)
	}
}

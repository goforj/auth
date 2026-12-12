package authgorm_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/session"
	"gorm.io/gorm"
)

// TestCompleteBrowserRollback separates single-use state from the provisional account and session.
func TestCompleteBrowserRollback(t *testing.T) {
	for _, stage := range []string{"profile", "signing", "commit"} {
		t.Run(stage, func(t *testing.T) {
			db, flows, provider := newOAuthFixture(t)
			input := completeOAuthInput(startOAuth(t, flows, provider, nil))
			failure := errors.New("unavailable")
			signer, err := session.NewAccessTokens([]byte("0123456789abcdef0123456789abcdef"))
			if err != nil {
				t.Fatal(err)
			}
			var credentials authgorm.AccessCredentials = signer
			if stage == "signing" {
				credentials = browserSignerFailure{failure: failure}
			}
			if stage == "commit" {
				if err := db.Exec("CREATE TABLE delayed_check (user_id INTEGER REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED)").Error; err != nil {
					t.Fatal(err)
				}
				if err := db.Exec("CREATE TRIGGER check_provider AFTER INSERT ON auth_sessions BEGIN INSERT INTO delayed_check VALUES (-1); END").Error; err != nil {
					t.Fatal(err)
				}
			}
			prepared := false
			prepare := func(tx *gorm.DB, p auth.Principal) error {
				var count int64
				if err := tx.Table("auth_sessions").Where("id=? AND user_id=?", p.SessionID, p.AccountID).Count(&count).Error; err != nil {
					return err
				}
				prepared = count == 1
				if stage == "profile" {
					return failure
				}
				return nil
			}
			result, pair, err := flows.CompleteBrowser(t.Context(), provider, input, credentials, 0, prepare)
			if !prepared || err == nil || result.AccountID != 0 || result.Login.Refresh.Encode() != "" || pair != (session.TokenPair{}) {
				t.Fatalf("provisional state leaked or callback skipped: %v", err)
			}
			if stage == "commit" {
				if !strings.Contains(err.Error(), "FOREIGN KEY") {
					t.Fatal(err)
				}
			} else if !errors.Is(err, failure) {
				t.Fatal(err)
			}
			for _, table := range []string{"users", "auth_identities", "auth_sessions"} {
				if oauthCount(t, db, table) != 0 {
					t.Fatalf("committed %s", table)
				}
			}
			if _, _, err := flows.CompleteBrowser(t.Context(), provider, input, signer, 0, nil); !errors.Is(err, authgorm.ErrOAuthState) || provider.calls.Load() != 1 {
				t.Fatalf("callback replay: %v", err)
			}
		})
	}
}

// TestCompleteBrowser keeps linking independent of token issuance and signs only a fresh login.
func TestCompleteBrowser(t *testing.T) {
	db, flows, provider := newOAuthFixture(t)
	owner := seedOAuthLocal(t, db, 1, "owner@example.test", true)
	link := completeOAuthInput(startOAuth(t, flows, provider, &owner))
	link.Principal = owner
	result, pair, err := flows.CompleteBrowser(t.Context(), provider, link, &session.AccessTokens{}, 0, func(*gorm.DB, auth.Principal) error { return errors.New("unexpected preparation") })
	if err != nil || !result.Linked || pair != (session.TokenPair{}) || oauthCount(t, db, "auth_sessions") != 1 {
		t.Fatalf("link changed login: %v", err)
	}
	signer, err := session.NewAccessTokens([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	input := completeOAuthInput(startOAuth(t, flows, provider, nil))
	before := time.Now()
	result, pair, err = flows.CompleteBrowser(t.Context(), provider, input, signer, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := signer.Verify(pair.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if claims.AccountID != owner.AccountID || claims.SessionID != result.Login.Refresh.SessionID() {
		t.Fatal("access claims do not identify the committed session")
	}
	if pair.RefreshToken != result.Login.Refresh.Encode() || result.RedirectTo != "/account" {
		t.Fatal("callback lost the refresh credential or return path")
	}
	if pair.AccessExpiresAt.Before(before.Add(time.Minute)) || pair.AccessExpiresAt.After(time.Now().Add(time.Minute)) {
		t.Fatal("callback ignored the configured access lifetime")
	}
}

// TestReturningProviderSigningFailure protects the prior session and audit timestamps during a signer outage.
func TestReturningProviderSigningFailure(t *testing.T) {
	db, flows, provider := newOAuthFixture(t)
	begin := func() authgorm.OAuthCompleteInput {
		return completeOAuthInput(startOAuth(t, flows, provider, nil))
	}
	first, err := flows.Complete(t.Context(), provider, begin())
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"users", "auth_identities"} {
		if err := db.Exec("UPDATE " + table + " SET last_login_at = NULL").Error; err != nil {
			t.Fatal(err)
		}
	}
	provider.identity.DisplayName = "Uncommitted name"
	_, pair, err := flows.CompleteBrowser(t.Context(), provider, begin(), &session.AccessTokens{}, 0, nil)
	if !errors.Is(err, session.ErrInvalidAccess) || pair != (session.TokenPair{}) {
		t.Fatalf("unexpected signing outcome: %v", err)
	}
	if oauthCount(t, db, "auth_sessions") != 1 {
		t.Fatal("failed sign-in created a second session")
	}
	var count int64
	if err := db.Table("auth_sessions").Where("id=? AND revoked_at IS NULL", first.Login.Refresh.SessionID()).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("prior session changed: %v", err)
	}
	if err := db.Table("users").Joins("JOIN auth_identities ON auth_identities.user_id=users.id").Where("users.last_login_at IS NULL AND auth_identities.last_login_at IS NULL AND provider_display_name=?", first.Identity.ProviderDisplayName).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("failed login changed activity or provider metadata: %v", err)
	}
}

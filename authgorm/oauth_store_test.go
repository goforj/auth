package authgorm_test

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/oauthflow"
	"github.com/goforj/auth/session"
)

// TestProviderStore checks migrated SQLite sessions and exact callback binding before exchange.
func TestProviderStore(t *testing.T) {
	db, _, provider := newOAuthFixture(t)
	for _, name := range []string{"000004_browser_sessions", "000005_session_lifetime"} {
		raw, err := os.ReadFile("migrations/" + name + ".sqlite.sql")
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Exec(string(raw)).Error; err != nil {
			t.Fatal(err)
		}
	}
	key, err := session.NewAccessTokens([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	options := oauthflow.Options(oauthOptions())
	options.SessionIdleTTL = time.Hour
	f, err := oauthflow.New(authgorm.New(db).OAuth(), options)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	start, err := f.Begin(ctx, provider, oauthflow.StartInput{})
	if err != nil {
		t.Fatal(err)
	}
	in := oauthflow.CompleteInput{Code: "fixture", State: start.State, BrowserBinding: start.BrowserBinding}
	result, pair, err := f.CompleteBrowser(ctx, provider, in, key, 2*time.Hour)
	if err != nil || !pair.RefreshExpiresAt.Equal(pair.AccessExpiresAt) {
		t.Fatalf("sign-in: %v", err)
	}
	principal := auth.Principal{AccountID: result.AccountID, SessionID: result.Login.Refresh.SessionID()}
	if _, err := auth.NewBrowser(authgorm.New(db), key).Refresh(ctx, pair.RefreshToken, session.Client{}); err != nil {
		t.Fatal(err)
	}
	if rows, err := f.Identities(ctx, principal); err != nil || len(rows) != 1 {
		t.Fatalf("links: %v", err)
	}
	if err := db.Exec("UPDATE auth_sessions SET revoked_at=? WHERE id=?", time.Now().UTC(), principal.SessionID).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := f.Begin(ctx, provider, oauthflow.StartInput{Link: &principal}); !errors.Is(err, oauthflow.ErrUnauthorized) {
		t.Fatalf("revoked owner: %v", err)
	}
	if _, err := f.Complete(ctx, provider, oauthflow.CompleteInput{State: in.State, Code: in.Code, BrowserBinding: strings.Repeat("x", 32)}); !errors.Is(err, oauthflow.ErrState) {
		t.Fatalf("replay: %v", err)
	}
}

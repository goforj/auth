package nativeorm

import (
	"context"
	"crypto/rand"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/oauthflow"
	"github.com/goforj/auth/ormauth"
	"github.com/goforj/auth/session"
)

// directoryProvider simulates an exchange and checks the original nonce and verifier.
type directoryProvider struct {
	identity  oauth.Identity
	exchanges atomic.Int32
}

// Name scopes each external subject to its configured provider.
func (p *directoryProvider) Name() string { return p.identity.Provider }

// Enabled keeps the test offline.
func (*directoryProvider) Enabled() bool { return true }

// AuthCodeURL accepts only a fully prepared authorization request.
func (*directoryProvider) AuthCodeURL(s *oauth.State, uri string) (string, error) {
	if s.CodeVerifier == "" || s.Nonce == "" || uri == "" {
		return "", oauth.ErrInvalidConfig
	}
	return "https://directory.example/authorize?state=" + s.State, nil
}

// ResolveIdentity counts exchanges to expose any callback replay.
func (p *directoryProvider) ResolveIdentity(_ context.Context, c oauth.Callback) (oauth.Identity, error) {
	p.exchanges.Add(1)
	if c.CodeVerifier == "" || c.Nonce == "" || c.Code != "one-time" || c.RedirectURI != "https://team.example/callback" {
		return oauth.Identity{}, oauth.ErrInvalidCallback
	}
	return p.identity, nil
}

// TestProviderLifecycle checks callback scope, single consumption, rollback, login and explicit linking.
func TestProviderLifecycle(t *testing.T) {
	db := openFixture(t)
	ctx := t.Context()
	key, err := session.NewAccessTokens([]byte(rand.Text()))
	if err != nil {
		t.Fatal(err)
	}
	store := newStore(db)
	flow := func(app string) *oauthflow.Flow {
		t.Helper()
		f, err := oauthflow.New(store, oauthflow.Options{AppID: app, CallbackURI: func(string) string { return "https://team.example/callback" }, AllowSignup: true, SessionTTL: time.Hour, SessionIdleTTL: 10 * time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	a, b := flow("team"), flow("team")
	provider := &directoryProvider{identity: oauth.Identity{Provider: "offline", Subject: "42", Email: "lee@example.test", EmailVerified: true, Username: "Lee"}}
	start := func(p oauth.Provider, link *auth.Principal) oauthflow.CompleteInput {
		t.Helper()
		s, err := a.Begin(ctx, p, oauthflow.StartInput{Link: link, RedirectTo: "/home"})
		if err != nil {
			t.Fatal(err)
		}
		return oauthflow.CompleteInput{State: s.State, BrowserBinding: s.BrowserBinding, Code: "one-time"}
	}
	in := start(provider, nil)
	wrong := in
	wrong.BrowserBinding = rand.Text()
	for _, tc := range []struct {
		f     *oauthflow.Flow
		input oauthflow.CompleteInput
	}{{flow("other"), in}, {b, wrong}} {
		if _, err := tc.f.Complete(ctx, provider, tc.input); !errors.Is(err, oauthflow.ErrState) {
			t.Fatalf("wrong scope: %v", err)
		}
	}
	if provider.exchanges.Load() != 0 {
		t.Fatal("invalid binding reached provider")
	}
	if r, pair, err := b.CompleteBrowser(ctx, provider, in, &session.AccessTokens{}, 0); !errors.Is(err, session.ErrInvalidAccess) || r.AccountID != 0 || pair != (session.TokenPair{}) {
		t.Fatalf("failed signing: %v", err)
	}
	var n int
	if err := db.QueryRow("SELECT (SELECT count(*) FROM users WHERE username='lee')+(SELECT count(*) FROM auth_sessions WHERE user_id IN (SELECT id FROM users WHERE username='lee'))+(SELECT count(*) FROM auth_identities WHERE provider='offline')").Scan(&n); err != nil || n != 0 {
		t.Fatalf("partial login: %d %v", n, err)
	}
	if _, err := a.Complete(ctx, provider, in); !errors.Is(err, oauthflow.ErrState) {
		t.Fatalf("reopened callback: %v", err)
	}
	in = start(provider, nil)
	type outcome struct {
		r    oauthflow.Result
		pair session.TokenPair
		err  error
	}
	done := make(chan outcome, 2)
	for _, f := range []*oauthflow.Flow{a, b} {
		go func() {
			r, pair, err := f.CompleteBrowser(ctx, provider, in, key, time.Hour)
			done <- outcome{r, pair, err}
		}()
	}
	var win outcome
	denied := 0
	for range 2 {
		got := <-done
		if errors.Is(got.err, oauthflow.ErrState) {
			denied++
		} else if got.err != nil {
			t.Fatal(got.err)
		} else {
			win = got
		}
	}
	if denied != 1 || provider.exchanges.Load() != 2 || !win.r.Created || win.r.RedirectTo != "/home" || !win.pair.AccessExpiresAt.Equal(win.pair.RefreshExpiresAt) {
		t.Fatal("callback did not produce exactly one bounded login")
	}
	browser := auth.NewBrowser(store, key)
	if _, err := browser.Authenticate(ctx, win.pair.AccessToken, "", session.Client{}); err != nil {
		t.Fatal(err)
	}
	native := store.Browser(key, ormauth.BrowserPolicy{WriteInterval: time.Minute})
	renewed, err := native.Refresh(ctx, win.pair.RefreshToken, session.Client{})
	if err != nil || renewed.IssuedTokens() == nil || renewed.AccountID != win.r.AccountID {
		t.Fatalf("provider session renewal got %v", err)
	}
	if _, err := browser.Refresh(ctx, renewed.IssuedTokens().RefreshToken, session.Client{}); err != nil {
		t.Fatal(err)
	}
	owner := auth.Principal{AccountID: win.r.AccountID, SessionID: win.r.Login.Refresh.SessionID()}
	if err := a.Unlink(ctx, owner, "offline", "42"); !errors.Is(err, oauthflow.ErrLastAuthMethod) {
		t.Fatalf("last method: %v", err)
	}
	other := &directoryProvider{identity: oauth.Identity{Provider: "second", Subject: "88", Email: provider.identity.Email, EmailVerified: true}}
	if _, err := a.Complete(ctx, other, start(other, nil)); !errors.Is(err, oauthflow.ErrLinkRequired) {
		t.Fatalf("auto-link: %v", err)
	}
	link := start(other, &owner)
	link.Principal = auth.Principal{AccountID: owner.AccountID, SessionID: "different"}
	if _, err := b.Complete(ctx, other, link); !errors.Is(err, oauthflow.ErrState) {
		t.Fatalf("wrong link session: %v", err)
	}
	link.Principal = owner
	if result, pair, err := b.CompleteBrowser(ctx, other, link, key, 0); err != nil || !result.Linked || pair != (session.TokenPair{}) {
		t.Fatalf("link: %v", err)
	}
	if rows, err := a.Identities(ctx, owner); err != nil || len(rows) != 2 {
		t.Fatalf("links: %d %v", len(rows), err)
	}
	if err := a.Unlink(ctx, owner, "offline", "42"); err != nil {
		t.Fatal(err)
	}
	other.identity.DisplayName = "Updated"
	if r, err := a.Complete(ctx, other, start(other, nil)); err != nil || r.AccountID != owner.AccountID || r.Created || r.Identity.ProviderDisplayName != "Updated" {
		t.Fatalf("repeat login: %v", err)
	}
	link = start(provider, &owner)
	link.Principal = owner
	if err := browser.Revoke(ctx, owner.AccountID, owner.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Complete(ctx, provider, link); !errors.Is(err, oauthflow.ErrUnauthorized) {
		t.Fatalf("revoked link: %v", err)
	}
}

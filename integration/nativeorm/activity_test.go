package nativeorm

import (
	"context"
	"crypto/rand"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authweb"
	"github.com/goforj/auth/ormauth"
	"github.com/goforj/auth/session"
)

var _ authweb.ProtectedResult[string] = ormauth.Activity{}

// TestBrowserActivity checks application callbacks and database coordination across instances.
func TestBrowserActivity(t *testing.T) {
	ctx := t.Context()
	pool := openFixture(t)
	key, err := session.NewAccessTokens([]byte(rand.Text()))
	if err != nil {
		t.Fatal(err)
	}
	store := newStore(pool)
	password := rand.Text()
	id, err := store.CreateLocal(ctx, auth.PasswordPolicy{}, auth.LocalCredentials{
		Username: "reader",
		Email:    "reader@example.test",
		Password: password,
		Active:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var changes atomic.Int32
	policy := ormauth.BrowserPolicy{
		IdleTimeout:   time.Hour,
		WriteInterval: time.Minute,
		RotationGrace: time.Minute,
		OnChange: func(ctx context.Context, p auth.Principal) {
			if p.AccountID != id || p.SessionID == "" {
				t.Error("unexpected principal")
			}
			changes.Add(1)
		},
	}
	first := store.Browser(key, policy)
	second := newStore(pool).Browser(key, policy)
	client := session.Client{UserAgent: "example", IPAddress: "127.0.0.1"}
	login := func() session.TokenPair {
		t.Helper()
		_, pair, err := first.Login(ctx, auth.LoginInput{Login: "reader", Password: password})
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}
	pair := login()
	active, err := second.Authenticate(ctx, pair.AccessToken, "", client)
	if err != nil || active.AccountID != id || active.PublicProfile() != "reader" || active.IssuedTokens() != nil || changes.Load() != 0 {
		t.Fatalf("expected read-only access, got %v", err)
	}
	principal, ok := auth.FromContext(active.Context(ctx))
	if !ok || principal != active.Principal {
		t.Fatal("request identity mismatch")
	}
	if _, err := pool.ExecContext(ctx, query("UPDATE auth_sessions SET last_seen_at=$1 WHERE id=$2"), time.Now().UTC().Add(-2*time.Minute), active.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Authenticate(ctx, pair.AccessToken, "", client); err != nil || changes.Load() != 1 {
		t.Fatalf("expected activity write, got %v", err)
	}
	renewed, err := second.Authenticate(ctx, "", pair.RefreshToken, client)
	if err != nil || renewed.IssuedTokens() == nil || renewed.IssuedTokens().RefreshToken != pair.RefreshToken {
		t.Fatalf("expected automatic renewal, got %v", err)
	}
	results := make(chan error, 2)
	for _, browser := range []*ormauth.Browser{first, second} {
		go func() {
			_, err := browser.Refresh(ctx, pair.RefreshToken, client)
			results <- err
		}()
	}
	success := 0
	for range 2 {
		err := <-results
		if err == nil {
			success++
		} else if !errors.Is(err, auth.ErrBrowserUnauthorized) {
			t.Fatal(err)
		}
	}
	if success != 1 || changes.Load() != 3 {
		t.Fatalf("commits %d, callbacks %d", success, changes.Load())
	}
	recovered, err := first.Authenticate(ctx, "", pair.RefreshToken, client)
	if err != nil || recovered.IssuedTokens() == nil || recovered.IssuedTokens().RefreshToken != "" {
		t.Fatalf("expected access-only renewal, got %v", err)
	}
	if _, err := second.Authenticate(ctx, "", pair.RefreshToken, session.Client{}); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("client mismatch got %v", err)
	}
	if _, err := pool.ExecContext(ctx, query("UPDATE auth_sessions SET previous_refresh_valid_until=$1 WHERE id=$2"), time.Now().UTC().Add(-time.Minute), active.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Authenticate(ctx, "", pair.RefreshToken, client); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("expired overlap got %v", err)
	}
	if err := second.Revoke(ctx, id, active.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Authenticate(ctx, pair.AccessToken, "", client); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("revoked session got %v", err)
	}
	if changes.Load() != 5 {
		t.Fatalf("callbacks %d, want 5", changes.Load())
	}
	idle := login()
	token, err := session.ParseRefreshToken(idle.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.ExecContext(ctx, query("UPDATE auth_sessions SET last_seen_at=$1 WHERE id=$2"), time.Now().UTC().Add(-2*time.Hour), token.SessionID()); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Authenticate(ctx, idle.AccessToken, idle.RefreshToken, client); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("idle access got %v", err)
	}
	if _, err := first.Refresh(ctx, idle.RefreshToken, client); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("idle refresh got %v", err)
	}
}

// unavailableSigner models a transient signing failure while keeping verification available.
type unavailableSigner struct {
	auth.AccessCredentials
	failure error
}

// Sign prevents publication of credentials when signing fails.
func (s unavailableSigner) Sign(session.Access) (string, error) { return "", s.failure }

// TestBrowserCommit checks interoperability with existing logins and a failed rotation.
func TestBrowserCommit(t *testing.T) {
	ctx := t.Context()
	pool := openFixture(t)
	store := newStore(pool)
	signer, err := session.NewAccessTokens([]byte(rand.Text()))
	if err != nil {
		t.Fatal(err)
	}
	password := rand.Text()
	input := auth.LocalCredentials{
		Username: "interoperable",
		Email:    "interoperable@example.test",
		Password: password,
		Active:   true,
	}
	id, err := store.CreateLocal(ctx, auth.PasswordPolicy{}, input)
	if err != nil {
		t.Fatal(err)
	}
	legacy := auth.NewBrowser(store, signer)
	_, pair, err := legacy.Login(ctx, auth.LoginInput{Login: input.Username, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("signer unavailable")
	callbacks := 0
	policy := ormauth.BrowserPolicy{
		OnChange: func(context.Context, auth.Principal) { callbacks++ },
	}
	broken := store.Browser(unavailableSigner{signer, failure}, policy)
	if result, err := broken.Refresh(ctx, pair.RefreshToken, session.Client{}); !errors.Is(err, failure) || result.IssuedTokens() != nil || callbacks != 0 {
		t.Fatalf("expected rollback with no callback, got %v and %d callbacks", err, callbacks)
	}
	browser := store.Browser(signer, policy)
	activity, err := browser.Refresh(ctx, pair.RefreshToken, session.Client{})
	if err != nil || activity.AccountID != id || callbacks != 1 {
		t.Fatalf("retry got %v and %d callbacks", err, callbacks)
	}
	if _, err := browser.Authenticate(ctx, "", pair.RefreshToken, session.Client{}); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("expected strict rotation by default, got %v", err)
	}
	if _, err := legacy.Authenticate(ctx, activity.IssuedTokens().AccessToken, "", session.Client{}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.ExecContext(ctx, query("UPDATE users SET active=FALSE WHERE id=$1"), id); err != nil {
		t.Fatal(err)
	}
	if _, err := browser.Authenticate(ctx, activity.IssuedTokens().AccessToken, "", session.Client{}); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("expected disabled account rejection, got %v", err)
	}
}

// TestBrowserLifetime checks the stored lifetime when a login predates the request policy.
func TestBrowserLifetime(t *testing.T) {
	ctx := t.Context()
	pool := openFixture(t)
	store := newStore(pool)
	signer, err := session.NewAccessTokens([]byte(rand.Text()))
	if err != nil {
		t.Fatal(err)
	}
	password := rand.Text()
	id, err := store.CreateLocal(ctx, auth.PasswordPolicy{}, auth.LocalCredentials{
		Username: "lifetime",
		Email:    "lifetime@example.test",
		Password: password,
		Active:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	legacy := auth.NewBrowser(store, signer).
		WithPolicy(auth.LoginPolicy{SessionTTL: time.Hour}, time.Minute).
		WithIdleTimeout(5 * time.Minute)
	_, pair, err := legacy.Login(ctx, auth.LoginInput{Login: "lifetime", Password: password})
	if err != nil {
		t.Fatal(err)
	}
	browser := store.Browser(signer, ormauth.BrowserPolicy{})
	if _, err := browser.Authenticate(ctx, "", "", session.Client{}); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("missing cookies got %v", err)
	}
	next, err := browser.Refresh(ctx, pair.RefreshToken, session.Client{})
	if err != nil {
		t.Fatal(err)
	}
	if next.AccountID != id || next.IssuedTokens() == nil || next.IssuedTokens().RefreshExpiresAt.After(time.Now().Add(5*time.Minute)) {
		t.Fatal("expected persisted idle lifetime")
	}
	if _, err := pool.ExecContext(ctx, query("UPDATE auth_sessions SET absolute_expires_at=NULL WHERE id=$1"), next.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := browser.Authenticate(ctx, next.IssuedTokens().AccessToken, "", session.Client{}); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("missing absolute deadline got %v", err)
	}
	if _, err := pool.ExecContext(ctx, query("DELETE FROM auth_sessions WHERE id=$1"), next.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := browser.Refresh(ctx, next.IssuedTokens().RefreshToken, session.Client{}); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("missing session got %v", err)
	}
}

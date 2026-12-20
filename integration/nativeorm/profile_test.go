package nativeorm

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authorm"
	"github.com/goforj/auth/session"
)

// TestRegistrationProfile checks that failed signup and rolled back changes leave no visible state.
func TestRegistrationProfile(t *testing.T) {
	ctx := t.Context()
	pool := openFixture(t)
	store := newStore(pool)
	key, err := session.NewAccessTokens([]byte(rand.Text()))
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("signing unavailable")
	in := auth.LocalCredentials{Email: "registration@example.test", Password: rand.Text(), Active: true}
	policy := authorm.BrowserPolicy{
		Login: auth.LoginPolicy{SessionTTL: time.Hour, RememberTTL: 48 * time.Hour},
	}
	passwords := auth.PasswordPolicy{}
	broken := store.Browser(unavailableSigner{key, failure}, policy)
	if id, pair, err := broken.Register(ctx, passwords, in, false, session.Client{}); !errors.Is(err, failure) || id != 0 || pair.AccessToken != "" {
		t.Fatalf("failed signup returned id %d, error %v", id, err)
	}
	browser := store.Browser(key, policy)
	id, pair, err := browser.Register(ctx, passwords, in, true, session.Client{})
	if err != nil {
		t.Fatal(err)
	}
	active, err := browser.Authenticate(ctx, pair.AccessToken, "", session.Client{})
	if err != nil || active.AccountID != id || active.PublicProfile() != in.Email || time.Until(pair.RefreshExpiresAt) < 47*time.Hour {
		t.Fatalf("registered session got %v", err)
	}
	if err := store.UpdateProfile(ctx, id, " ", "invalid"); err == nil {
		t.Fatal("accepted an empty display name")
	}
	var changes []authorm.GrantChange
	grants := store.Grants().OnChange(func(ctx context.Context, c authorm.GrantChange) { changes = append(changes, c) })
	err = grants.WithinGrants(ctx, func(tx auth.GrantTx) error {
		if err := tx.SetEmail(ctx, id, "rollback@example.test", time.Now().UTC()); err != nil {
			return err
		}
		return failure
	})
	if !errors.Is(err, failure) || len(changes) != 0 {
		t.Fatalf("rollback got %v and %d changes", err, len(changes))
	}
	service := auth.NewGrants(grants, passwords, mailbox{pool}, auth.GrantOptions{ExposeTokens: true})
	reset, err := service.RequestPasswordReset(ctx, in.Email, auth.GrantClient{})
	if err != nil || reset.Token == "" || reset.DeliveryError != nil {
		t.Fatalf("reset request failed %v", err)
	}
	verify, err := service.RequestEmailVerification(ctx, id, auth.GrantClient{})
	if err != nil || verify.Token == "" || verify.DeliveryError != nil {
		t.Fatalf("verification request failed %v", err)
	}
	if err := store.UpdateProfile(ctx, id, "New Name", "newaddress@example.test"); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateProfile(ctx, id, "New Name", in.Email); err != nil {
		t.Fatal(err)
	}
	if err := service.VerifyEmail(ctx, verify.Token); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("old address link got %v", err)
	}
	if err := service.ResetPassword(ctx, reset.Token, rand.Text()); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("old reset got %v", err)
	}
	if err := service.ReplacePassword(ctx, id, rand.Text()); err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].AccountID != id || len(changes[0].RevokedSessionIDs) != 1 || changes[0].RevokedSessionIDs[0] != active.SessionID {
		t.Fatal("expected one committed account and session change")
	}
	if _, err := browser.Authenticate(ctx, pair.AccessToken, "", session.Client{}); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("operator reset got %v", err)
	}
	now := time.Now().UTC()
	for _, clean := range []func(context.Context, time.Time) (int64, error){
		store.CleanupExpiredPasswordResets,
		store.CleanupExpiredEmailVerifications,
	} {
		if n, err := clean(ctx, now); err != nil || n < 1 {
			t.Fatalf("grant cleanup removed %d, error %v", n, err)
		}
	}
	if _, err := store.CleanupExpiredLoginAttempts(ctx, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CleanupExpiredOAuthStates(ctx, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.ExecContext(ctx, query("UPDATE auth_sessions SET expires_at=$1 WHERE id=$2"), now.Add(-time.Hour), active.SessionID); err != nil {
		t.Fatal(err)
	}
	found := false
	n, err := store.CleanupExpiredSessions(ctx, now, func(ids []string) {
		for _, sid := range ids {
			if sid == active.SessionID {
				found = true
			}
		}
	})
	if err != nil || n < 1 || !found {
		t.Fatalf("session cleanup removed %d, error %v", n, err)
	}
}

// TestEnsureLocal checks that a repeated bootstrap leaves the original account intact.
func TestEnsureLocal(t *testing.T) {
	ctx := t.Context()
	store := newStore(openFixture(t))
	policy := auth.PasswordPolicy{}
	input := auth.LocalCredentials{
		Username: "bootstrap",
		Email:    "bootstrap@example.test",
		Password: rand.Text(),
		Active:   true,
	}
	if _, err := store.EnsureLocal(ctx, policy, auth.LocalCredentials{}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("missing fields got %v", err)
	}
	created, err := store.EnsureLocal(ctx, policy, input)
	if err != nil || !created {
		t.Fatalf("initial bootstrap got %v, %v", created, err)
	}
	again := input
	again.Password = rand.Text()
	if created, err = store.EnsureLocal(ctx, policy, again); err != nil || created {
		t.Fatalf("repeat bootstrap got %v, %v", created, err)
	}
	if _, err := auth.New(store).Authenticate(ctx, auth.LoginInput{Login: input.Username, Password: input.Password}); err != nil {
		t.Fatal(err)
	}
}

// TestCleanupBatches checks that each cache callback sees only a committed batch.
func TestCleanupBatches(t *testing.T) {
	pool := openFixture(t)
	ctx := t.Context()
	store := newStore(pool)
	id, err := store.CreateLocal(ctx, auth.PasswordPolicy{}, auth.LocalCredentials{
		Username: "batch-user",
		Email:    "batch-user@example.test",
		Password: rand.Text(),
		Active:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, query("INSERT INTO auth_sessions (id,user_id,refresh_token_hash,expires_at) VALUES ($1,$2,'expired',CURRENT_TIMESTAMP)"))
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()
	for range 257 {
		if _, err := stmt.ExecContext(ctx, rand.Text(), id); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var batches, total int
	cutoff := time.Now().UTC().Add(time.Minute)
	removed, err := store.CleanupExpiredSessions(ctx, cutoff, func(ids []string) {
		batches++
		total += len(ids)
		if len(ids) > 256 {
			t.Errorf("batch contains %d rows", len(ids))
		}
		var remaining int
		if err := pool.QueryRowContext(ctx, query("SELECT COUNT(*) FROM auth_sessions WHERE id=$1"), ids[0]).Scan(&remaining); err != nil || remaining != 0 {
			t.Errorf("expected committed deletion, got %d rows and %v", remaining, err)
		}
	})
	if err != nil || removed < 257 || int(removed) != total || batches < 2 {
		t.Fatalf("removed %d, reported %d in %d batches, error %v", removed, total, batches, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.CleanupExpiredSessions(cancelled, cutoff, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled cleanup got %v", err)
	}
}

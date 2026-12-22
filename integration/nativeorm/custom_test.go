package nativeorm

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"example.com/nativeorm/internal/users"
	"github.com/goforj/auth"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/oauthflow"
	"github.com/goforj/auth/ormauth"
	"github.com/goforj/auth/session"
	"goforj.dev/orm"
)

// TestCustomProject shares one required-column insert across both credential types.
func TestCustomProject(t *testing.T) {
	db := openFixture(t)
	ctx := t.Context()
	if _, err := db.Exec("ALTER TABLE users ADD COLUMN organization_id BIGINT NOT NULL"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := db.Exec("ALTER TABLE users DROP COLUMN organization_id"); err != nil {
			t.Error(err)
		}
	}()
	blocked := errors.New("membership rejected")
	reject := true
	calls := 0
	store := newStore(db).WithCreateAccount(func(ctx context.Context, tx orm.DB, a ormauth.NewAccount) (int64, error) {
		calls++
		id, err := users.CreateAccount(ctx, tx, a)
		if err == nil && reject {
			return id, blocked
		}
		return id, err
	})
	input := auth.LocalCredentials{Username: "custom", Email: "custom@example.test", Password: rand.Text(), Active: true}
	local := func() (int64, error) { return store.CreateLocal(ctx, auth.PasswordPolicy{}, input) }
	flow, err := oauthflow.New(store, oauthflow.Options{AppID: "custom", AllowSignup: true, CallbackURI: func(string) string { return "https://team.example/callback" }, SessionTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	provider := &directoryProvider{identity: oauth.Identity{Provider: "custom", Subject: "20", Username: "Custom User", Email: "custom-oauth@example.test", EmailVerified: true}}
	remote := func() (int64, error) {
		s, err := flow.Begin(ctx, provider, oauthflow.StartInput{})
		if err != nil {
			return 0, err
		}
		out, err := flow.Complete(ctx, provider, oauthflow.CompleteInput{State: s.State, BrowserBinding: s.BrowserBinding, Code: "one-time"})
		return out.AccountID, err
	}
	for _, create := range []func() (int64, error){local, remote} {
		if id, err := create(); !errors.Is(err, blocked) || id != 0 {
			t.Fatalf("failed enrollment: id=%d err=%v", id, err)
		}
	}
	var count int
	if err := db.QueryRow("SELECT count(*) FROM users WHERE organization_id=7").Scan(&count); err != nil || count != 0 {
		t.Fatalf("rollback left %d rows: %v", count, err)
	}
	reject = false
	id, err := local()
	if err != nil || id <= 0 {
		t.Fatal(err)
	}
	other, err := remote()
	if err != nil || other <= 0 || other == id {
		t.Fatalf("provider account: %v", err)
	}
	if again, err := remote(); err != nil || again != other || calls != 4 {
		t.Fatalf("repeat login: %d inserts, %v", calls, err)
	}
	q := users.User{}.Query(orm.Open(db, orm.Config{Dialect: dialect()}))
	row, err := q.ByID(ctx, other)
	if err != nil || row.OrganizationID != 7 || row.PasswordHash != "" || row.Username != "custom_user" || row.EmailVerifiedAt == nil {
		t.Fatalf("provider preparation: %v", err)
	}
	row, err = q.ByID(ctx, id)
	if err != nil || row.OrganizationID != 7 || row.PasswordHash == "" || row.PasswordHash == input.Password || row.EmailVerifiedAt != nil {
		t.Fatalf("local preparation: %v", err)
	}
}

// TestSessionRace requires exactly one refresh winner across independent browser instances.
func TestSessionRace(t *testing.T) {
	db := openFixture(t)
	ctx := t.Context()
	store := newStore(db)
	input := auth.LocalCredentials{Username: "racer", Email: "racer@example.test", Password: rand.Text(), Active: true}
	id, err := store.CreateLocal(ctx, auth.PasswordPolicy{}, input)
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewAccessTokens([]byte(rand.Text()))
	if err != nil {
		t.Fatal(err)
	}
	browser := auth.NewBrowser(store, key).WithIdleTimeout(time.Minute)
	login := auth.LoginInput{Login: "RACER", Password: input.Password}
	wrong := login
	wrong.Password = "wrong"
	if _, _, err := browser.Login(ctx, wrong); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	_, pair, err := browser.Login(ctx, login)
	if err != nil {
		t.Fatal(err)
	}
	outcomes := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := auth.NewBrowser(newStore(db), key).Refresh(ctx, pair.RefreshToken, session.Client{})
			outcomes <- err
		}()
	}
	wins := 0
	for range 2 {
		if err := <-outcomes; err == nil {
			wins++
		} else if !errors.Is(err, auth.ErrBrowserUnauthorized) {
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatalf("refresh winners: %d", wins)
	}
	rows, err := store.Sessions().ActiveForAccount(ctx, id, time.Now())
	if err != nil || len(rows) != 1 {
		t.Fatalf("session count: %d %v", len(rows), err)
	}
	if err := store.Revoke(ctx, id+1, rows[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := browser.Authenticate(ctx, pair.AccessToken, "", session.Client{}); err != nil {
		t.Fatal(err)
	}
	if err := store.Sessions().RevokeForAccount(ctx, id, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := browser.Authenticate(ctx, pair.AccessToken, "", session.Client{}); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("revoked session: %v", err)
	}
}

// suspended models a Project that adds a membership rule to stock credentials.
type suspended struct{ auth.Accounts }

// SessionOwner denies access even while the stock account remains active.
func (s suspended) SessionOwner(context.Context, int64, bool) (auth.SessionOwner, error) {
	return auth.SessionOwner{}, auth.ErrAccountNotFound
}

// TestProjectPolicy checks a derived store cannot change the original App's policy.
func TestProjectPolicy(t *testing.T) {
	db := openFixture(t)
	ctx := t.Context()
	original := newStore(db)
	restricted := original.WithAccounts(func(_ orm.DB, base auth.Accounts) auth.Accounts { return suspended{base} })
	input := auth.LocalCredentials{Username: "policy", Email: "policy@example.test", Password: rand.Text(), Active: true}
	id, err := original.CreateLocal(ctx, auth.PasswordPolicy{}, input)
	if err != nil {
		t.Fatal(err)
	}
	login := auth.LoginInput{Login: input.Username, Password: input.Password}
	if _, err := auth.New(restricted).Authenticate(ctx, login); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("suspended login: %v", err)
	}
	rows, err := original.Sessions().ActiveForAccount(ctx, id, time.Now())
	if err != nil || len(rows) != 0 {
		t.Fatalf("suspended login left sessions: %v", err)
	}
	result, err := auth.New(original).Authenticate(ctx, login)
	if err != nil {
		t.Fatal(err)
	}
	sid := result.Refresh.SessionID()
	if _, err := restricted.ActiveSession(ctx, sid, time.Now()); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("suspended read: %v", err)
	}
	snapshot, err := original.ActiveSession(ctx, sid, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := restricted.RotateDigest(ctx, snapshot, rand.Text(), snapshot.ExpiresAt, session.Client{}); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("suspended refresh: %v", err)
	}
	if err := restricted.Grants().WithinGrants(ctx, func(tx auth.GrantTx) error {
		a, err := tx.Lock(ctx, id)
		if err == nil && a.Active {
			t.Fatal("suspended recovery")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := restricted.WithinOAuth(ctx, func(tx oauthflow.Tx) error {
		a, err := tx.Lock(ctx, id)
		if err == nil && a.Active {
			t.Fatal("suspended provider login")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

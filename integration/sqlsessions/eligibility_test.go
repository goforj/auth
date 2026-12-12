package sqlsessions_test

import (
	"context"
	"errors"
	"testing"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/authsql"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/oauthflow"
	"github.com/goforj/auth/oauthflow/oauthsql"
	"github.com/goforj/auth/session"
	"gorm.io/gorm"
)

// teamDirectory adds one Project rule while keeping the stock credential operations.
type teamDirectory struct {
	auth.Accounts
	db    authsql.Executor
	query string
}

// SessionOwner reads membership after reserving the account on writes.
func (d teamDirectory) SessionOwner(ctx context.Context, id int64, lock bool) (auth.SessionOwner, error) {
	owner, err := d.Accounts.SessionOwner(ctx, id, lock)
	if err != nil {
		return auth.SessionOwner{}, err
	}
	var team int64
	if err := d.db.QueryRowContext(ctx, d.query, id).Scan(&team); err != nil {
		return auth.SessionOwner{}, err
	}
	if team != 42 {
		return auth.SessionOwner{}, auth.ErrAccountNotFound
	}
	return owner, nil
}

// checkEligibility wires one rule, then exercises every derived service before and after removal.
func checkEligibility(t *testing.T, name string, db, other *gorm.DB, key *session.AccessTokens) {
	ctx := t.Context()
	query := "SELECT organization_id FROM users WHERE id=$1"
	var login auth.BrowserStore
	var recovery auth.GrantStore
	var providers oauthflow.Store
	if name == "postgres" {
		pool, err := db.DB()
		if err != nil {
			t.Fatal(err)
		}
		store := authsql.Postgres(pool).WithAccounts(func(q authsql.Executor) auth.Accounts {
			return teamDirectory{authsql.DefaultAccounts(q), q, query}
		})
		login, recovery, providers = store, store.Grants(), oauthsql.New(store)
	} else {
		if name == "gorm-mysql" {
			query = "SELECT organization_id FROM users WHERE id=?"
		}
		store := authgorm.New(db).WithAccounts(func(tx *gorm.DB) auth.Accounts {
			return teamDirectory{authgorm.DefaultAccounts(tx), tx.Statement.ConnPool, query}
		})
		login, recovery, providers = store, store.Grants(), store.OAuth()
	}
	id, input := transactionAccount(t, db, "member")
	b := auth.NewBrowser(login, key)
	_, pair, err := b.Login(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseRefreshToken(pair.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	owner := auth.Principal{AccountID: id, SessionID: token.SessionID()}
	g := auth.NewGrants(recovery, auth.PasswordPolicy{}, transactionDelivery{}, auth.GrantOptions{ExposeTokens: true})
	reset, err := g.RequestPasswordReset(ctx, input.Login, auth.GrantClient{})
	if err != nil || reset.Token == "" {
		t.Fatalf("request reset: %v", err)
	}
	verify, err := g.RequestEmailVerification(ctx, id, auth.GrantClient{})
	if err != nil || verify.Token == "" {
		t.Fatalf("request verification: %v", err)
	}
	f, err := oauthflow.New(providers, oauthflow.Options{AppID: "team", CallbackURI: func(string) string { return "https://team.example/callback" }})
	if err != nil {
		t.Fatal(err)
	}
	p := &transactionProvider{identity: oauth.Identity{Provider: "sql-contract", Subject: "employee"}}
	start := func(link *auth.Principal) oauthflow.CompleteInput {
		t.Helper()
		s, err := f.Begin(ctx, p, oauthflow.StartInput{Link: link})
		if err != nil {
			t.Fatal(err)
		}
		return oauthflow.CompleteInput{State: s.State, Code: "fixture", BrowserBinding: s.BrowserBinding, Principal: owner}
	}
	if result, err := f.Complete(ctx, p, start(&owner)); err != nil || !result.Linked {
		t.Fatalf("initial link: %v", err)
	}
	pending := start(&owner)
	change := func(team int) {
		t.Helper()
		if err := other.Exec("UPDATE users SET organization_id=? WHERE id=?", team, id).Error; err != nil {
			t.Fatal(err)
		}
	}
	change(99)
	if _, _, err := b.Login(ctx, input); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("login: %v", err)
	}
	if _, err := b.Authenticate(ctx, pair.AccessToken, "", session.Client{}); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("access: %v", err)
	}
	if _, err := b.Refresh(ctx, pair.RefreshToken, session.Client{}); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("refresh: %v", err)
	}
	if r, err := g.RequestPasswordReset(ctx, input.Login, auth.GrantClient{}); err != nil || r.Token != "" {
		t.Fatalf("reset issued: %v", err)
	}
	if err := g.ResetPassword(ctx, reset.Token, "Unexpected-change"); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("reset: %v", err)
	}
	if err := g.VerifyEmail(ctx, verify.Token); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("verify: %v", err)
	}
	if _, err := f.Complete(ctx, p, pending); !errors.Is(err, oauthflow.ErrUnauthorized) {
		t.Fatalf("pending link: %v", err)
	}
	if _, err := f.Complete(ctx, p, start(nil)); !errors.Is(err, oauthflow.ErrUnauthorized) {
		t.Fatalf("provider login: %v", err)
	}
	if err := f.Unlink(ctx, owner, p.Name(), p.identity.Subject); !errors.Is(err, oauthflow.ErrUnauthorized) {
		t.Fatalf("unlink: %v", err)
	}
	change(42)
	if list, err := f.Identities(ctx, owner); err != nil || len(list) != 1 {
		t.Fatalf("restored links: %v", err)
	}
	if err := g.VerifyEmail(ctx, verify.Token); err != nil {
		t.Fatal(err)
	}
	if err := g.ResetPassword(ctx, reset.Token, "Expected-change"); err != nil {
		t.Fatal(err)
	}
}

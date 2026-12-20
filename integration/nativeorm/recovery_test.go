package nativeorm

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authorm"
	"goforj.dev/orm"
)

// mailbox checks delivery visibility through a separate connection.
type mailbox struct{ db *sql.DB }

// SendPasswordReset requires a committed digest before accepting the message.
func (m mailbox) SendPasswordReset(ctx context.Context, d auth.PasswordResetDelivery) error {
	var id int64
	return m.db.QueryRowContext(ctx, query("SELECT id FROM auth_password_resets WHERE token_hash=$1 AND issued_email=$2 AND used_at IS NULL"), d.Token.Digest(), d.Recipient).Scan(&id)
}

// SendEmailVerification requires a committed binding before accepting the message.
func (m mailbox) SendEmailVerification(ctx context.Context, d auth.EmailVerificationDelivery) error {
	var id int64
	return m.db.QueryRowContext(ctx, query("SELECT id FROM auth_email_verifications WHERE token_hash=$1 AND issued_email=$2 AND used_at IS NULL"), d.Token.Digest(), d.Recipient).Scan(&id)
}

// TestStaffLifecycle exercises registration, login, change, verification and reset.
func TestStaffLifecycle(t *testing.T) {
	db := openFixture(t)
	ctx := t.Context()
	policy := auth.PasswordPolicy{MinLength: 10}

	accounts := newStore(db)

	in := auth.LocalCredentials{Username: "taylor", Email: "taylor@example.test", Password: "Secret-original", Active: true}
	if id, err := accounts.WithCreateAccount(func(ctx context.Context, tx orm.DB, a authorm.NewAccount) (int64, error) {
		_, err := authorm.CreateAccount(ctx, tx, a)
		return 0, err
	}).CreateLocal(ctx, policy, in); id != 0 || !errors.Is(err, auth.ErrInvalidAccountID) {
		t.Fatalf("invalid registration: %v", err)
	}
	id, err := accounts.CreateLocal(ctx, policy, in)
	if err != nil {
		t.Fatal(err)
	}
	store := accounts.Grants()
	grants := auth.NewGrants(store, policy, mailbox{db}, auth.GrantOptions{ExposeTokens: true, ResetResendInterval: time.Minute})
	login := auth.New(accounts)
	signIn := func(password string) string {
		t.Helper()
		result, err := login.Authenticate(ctx, auth.LoginInput{Login: in.Username, Password: password})
		if err != nil || result.AccountID != id {
			t.Fatalf("login: %v", err)
		}
		return result.Refresh.SessionID()
	}
	checkSessions := func(want int) {
		t.Helper()
		var count int
		if err := db.QueryRow(query("SELECT count(*) FROM auth_sessions WHERE user_id=$1 AND revoked_at IS NULL"), id).Scan(&count); err != nil || count != want {
			t.Fatalf("active sessions %d want %d: %v", count, want, err)
		}
	}
	sid := signIn(in.Password)
	signIn(in.Password)
	if err := grants.ChangePassword(ctx, id, "other", in.Password, "Secret-next"); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("unowned session: %v", err)
	}
	if err := grants.ChangePassword(ctx, id, sid, in.Password, "Secret-next"); err != nil {
		t.Fatal(err)
	}
	checkSessions(1)
	request := func() string {
		t.Helper()
		r, err := grants.RequestPasswordReset(ctx, " TAYLOR ", auth.GrantClient{})
		if err != nil || r.DeliveryError != nil || r.Token == "" {
			t.Fatalf("request: %v delivery: %v", err, r.DeliveryError)
		}
		return r.Token
	}
	verify := func() string {
		t.Helper()
		v, err := grants.RequestEmailVerification(ctx, id, auth.GrantClient{})
		if err != nil || v.DeliveryError != nil || v.Token == "" {
			t.Fatalf("verification: %v delivery: %v", err, v.DeliveryError)
		}
		return v.Token
	}
	first, old := request(), verify()
	if r, err := grants.RequestPasswordReset(ctx, in.Username, auth.GrantClient{}); err != nil || r.Token != "" {
		t.Fatalf("throttle: %v", err)
	}
	if err := grants.ChangeEmail(ctx, id, "new@example.test"); err != nil {
		t.Fatal(err)
	}
	if err := grants.VerifyEmail(ctx, old); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("prior email: %v", err)
	}
	if err := grants.ResetPassword(ctx, first, "Wrong-secret"); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("prior reset: %v", err)
	}
	current := verify()
	if err := grants.VerifyEmail(ctx, current); err != nil {
		t.Fatal(err)
	}
	if err := grants.VerifyEmail(ctx, current); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("replay: %v", err)
	}
	reset := request()
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- grants.ResetPassword(ctx, reset, "Secret-final") }()
	}
	wins := 0
	for range 2 {
		err := <-results
		if err == nil {
			wins++
		} else if !errors.Is(err, auth.ErrInvalidGrant) {
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatalf("reset winners %d", wins)
	}
	checkSessions(0)
	signIn("Secret-final")
	if err := grants.ReplacePassword(ctx, id, "Secret-operator"); err != nil {
		t.Fatal(err)
	}
	checkSessions(0)
	signIn("Secret-operator")
}

// query adapts the fixture's ordered parameters to the database driver.
func query(s string) string {
	if dialect() == orm.Postgres {
		return s
	}
	return strings.NewReplacer("$1", "?", "$2", "?").Replace(s)
}

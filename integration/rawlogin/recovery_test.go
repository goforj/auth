package rawlogin

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authsql"
	"golang.org/x/crypto/bcrypt"
)

// staffPasswords makes accidental fallback to bare bcrypt visible in every workflow.
type staffPasswords struct{}

// Hash uses minimum cost only for the integration fixture.
func (staffPasswords) Hash(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	return "staff:" + string(hash), err
}

// HasLocalPassword excludes accounts provisioned only by an identity provider.
func (staffPasswords) HasLocalPassword(hash string) bool {
	value, ok := strings.CutPrefix(hash, "staff:")
	return ok && (auth.Bcrypt{}).HasLocalPassword(value)
}

// Verify reads the same tagged credential that enrollment and resets produce.
func (staffPasswords) Verify(hash, password string) (bool, error) {
	return auth.Bcrypt{}.Verify(strings.TrimPrefix(hash, "staff:"), password)
}

// mailbox checks delivery visibility through a separate connection.
type mailbox struct{ db *sql.DB }

// SendPasswordReset requires a committed digest before accepting the message.
func (m mailbox) SendPasswordReset(ctx context.Context, d auth.PasswordResetDelivery) error {
	var id int64
	return m.db.QueryRowContext(ctx, "SELECT id FROM auth_password_resets WHERE token_hash=$1 AND issued_email=$2 AND used_at IS NULL", d.Token.Digest(), d.Recipient).Scan(&id)
}

// SendEmailVerification requires a committed binding before accepting the message.
func (m mailbox) SendEmailVerification(ctx context.Context, d auth.EmailVerificationDelivery) error {
	var id int64
	return m.db.QueryRowContext(ctx, "SELECT id FROM auth_email_verifications WHERE token_hash=$1 AND issued_email=$2 AND used_at IS NULL", d.Token.Digest(), d.Recipient).Scan(&id)
}

// TestStaffLifecycle runs the same codec across registration, login, change, verification and reset.
func TestStaffLifecycle(t *testing.T) {
	db := openFixture(t)
	ctx := t.Context()
	policy := auth.PasswordPolicy{MinLength: 10}
	codec := staffPasswords{}
	accounts := authsql.Postgres(db)
	enroll := accounts.Enrollment(policy).WithPasswords(codec)
	in := auth.LocalCredentials{Username: "taylor", Email: "taylor@example.test", Password: "Secret-original", Active: true}
	if id, err := enroll.CreateLocal(ctx, in, func(ctx context.Context, tx *sql.Tx, a auth.NewAccount) (int64, error) {
		_, err := authsql.CreateAccount(ctx, tx, a)
		return 0, err
	}); id != 0 || !errors.Is(err, auth.ErrInvalidAccountID) {
		t.Fatalf("invalid registration: %v", err)
	}
	id, err := enroll.CreateLocal(ctx, in, authsql.CreateAccount)
	if err != nil {
		t.Fatal(err)
	}
	store := accounts.Grants()
	grants := auth.NewGrants(store, policy, mailbox{db}, auth.GrantOptions{ExposeTokens: true, ResetResendInterval: time.Minute}).WithPasswords(codec)
	login := auth.New(accounts).WithPasswords(codec)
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
		if err := db.QueryRow("SELECT count(*) FROM auth_sessions WHERE user_id=$1 AND revoked_at IS NULL", id).Scan(&count); err != nil || count != want {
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
	if _, err := db.Exec("ALTER TABLE auth_sessions ADD CONSTRAINT reject_revocation CHECK (revoked_at IS NULL) NOT VALID"); err != nil {
		t.Fatal(err)
	}
	if err := grants.ResetPassword(ctx, reset, "Secret-final"); err == nil || errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("expected revocation failure: %v", err)
	}
	checkSessions(1)
	signIn("Secret-next")
	if _, err := db.Exec("ALTER TABLE auth_sessions DROP CONSTRAINT reject_revocation"); err != nil {
		t.Fatal(err)
	}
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

// membershipAccounts projects a Project membership condition into the locked recovery state.
type membershipAccounts struct {
	auth.GrantAccounts
	q authsql.Executor
}

// Lock treats a suspended member as inactive for requests and outstanding links.
func (a membershipAccounts) Lock(ctx context.Context, id int64) (auth.GrantAccount, error) {
	account, err := a.GrantAccounts.Lock(ctx, id)
	if err != nil {
		return auth.GrantAccount{}, err
	}
	var suspended bool
	err = a.q.QueryRowContext(ctx, "SELECT suspended FROM users WHERE id=$1", id).Scan(&suspended)
	account.Active = account.Active && !suspended
	return account, err
}

// TestProjectRecovery exercises a Project transaction and an eligibility change after issuance.
func TestProjectRecovery(t *testing.T) {
	ctx := t.Context()
	db := openFixture(t)
	if _, err := db.Exec("ALTER TABLE users ADD COLUMN suspended boolean NOT NULL DEFAULT false"); err != nil {
		t.Fatal(err)
	}
	policy := auth.PasswordPolicy{MinLength: 8}
	in := auth.LocalCredentials{Username: "kim", Email: "kim@example.test", Password: "Initial-pass", Active: true}
	id, err := authsql.Postgres(db).Enrollment(policy).WithPasswords(staffPasswords{}).CreateLocal(ctx, in, authsql.CreateAccount)
	if err != nil {
		t.Fatal(err)
	}
	store := authsql.Postgres(db).Grants().WithAccounts(func(q authsql.Executor) auth.GrantAccounts {
		return membershipAccounts{authsql.DefaultGrantAccounts(q), q}
	})
	g := auth.NewGrants(store, policy, mailbox{db}, auth.GrantOptions{ExposeTokens: true}).WithPasswords(staffPasswords{})
	for _, name := range []string{"unknown", in.Username} {
		r, err := g.RequestPasswordReset(ctx, name, auth.GrantClient{})
		if err != nil || r.DeliveryError != nil || (r.Token != "") != (name == in.Username) {
			t.Fatalf("request %q: %v", name, err)
		}
	}
	v, err := g.RequestEmailVerification(ctx, id, auth.GrantClient{})
	if err != nil || v.Token == "" {
		t.Fatalf("issue: %v", err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := g.ChangeEmailTx(ctx, store.BindTx(ctx, tx), id, "uncommitted@example.test"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	suspend := func(value bool) {
		t.Helper()
		if _, err := db.Exec("UPDATE users SET suspended=$1 WHERE id=$2", value, id); err != nil {
			t.Fatal(err)
		}
	}
	suspend(true)
	if err := g.VerifyEmail(ctx, v.Token); !errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatalf("suspension: %v", err)
	}
	if r, err := g.RequestPasswordReset(ctx, in.Username, auth.GrantClient{}); err != nil || r.Token != "" {
		t.Fatalf("suspended reset: %v", err)
	}
	suspend(false)
	if err := g.VerifyEmail(ctx, v.Token); err != nil {
		t.Fatal(err)
	}
}

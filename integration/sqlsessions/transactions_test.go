package sqlsessions_test

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"golang.org/x/crypto/bcrypt"
	gormmysql "gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// transactionSchemas snapshots the Project's original migrations, before the shipped forward inputs.
//
//go:embed testdata/transactions/*.sql
var transactionSchemas embed.FS

// TestSQLAccountTransactions exercises real constraints, locks, and commits on explicitly configured disposable servers.
func TestSQLAccountTransactions(t *testing.T) {
	pg, my := os.Getenv("SQLSESSIONS_POSTGRES_DSN"), os.Getenv("SQLSESSIONS_MYSQL_DSN")
	if pg == "" && my == "" {
		t.Skip("set both SQLSESSIONS DSNs to opt in to disposable account transaction tests")
	}
	if pg == "" || my == "" {
		t.Fatal("both SQL session databases are required")
	}
	for _, backend := range []struct{ name, dsn string }{{"postgres", pg}, {"mysql", my}} {
		t.Run(backend.name, func(t *testing.T) {
			db, other := transactionDB(t, backend.name, backend.dsn, false)
			t.Run("login then reset", func(t *testing.T) { sqlLoginReset(t, db, other, false) })
			t.Run("reset then login", func(t *testing.T) { sqlLoginReset(t, db, other, true) })
			t.Run("browser signing rollback", func(t *testing.T) { sqlBrowserLogin(t, db, other) })
			t.Run("login session failure rollback", func(t *testing.T) { sqlLoginRollback(t, backend.name, db) })
			t.Run("reset single claim and rollback", func(t *testing.T) { sqlGrantClaims(t, backend.name, db, other) })
			t.Run("oauth state single claim", func(t *testing.T) { sqlOAuthClaim(t, db, other) })
			t.Run("oauth provision rollback", func(t *testing.T) { sqlOAuthRollback(t, backend.name, db, false) })
			t.Run("oauth identity update rollback", func(t *testing.T) { sqlOAuthRollback(t, backend.name, db, true) })
			t.Run("oauth concurrent subject", func(t *testing.T) { sqlOAuthSubject(t, db, other) })
		})
	}
}

// transactionDB creates only a uniquely named namespace and never drops or clears the DSN's existing tables.
func transactionDB(t *testing.T, dialect, dsn string, lifetime bool) (*gorm.DB, *gorm.DB) {
	t.Helper()
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	name := "auth_contract_" + hex.EncodeToString(random[:])
	var adminDialector, childDialector gorm.Dialector
	if dialect == "postgres" {
		adminDialector = postgres.Open(dsn)
		if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
			parsed, err := url.Parse(dsn)
			if err != nil {
				t.Fatal("invalid PostgreSQL test DSN")
			}
			query := parsed.Query()
			query.Set("search_path", name)
			parsed.RawQuery = query.Encode()
			dsn = parsed.String()
		} else {
			dsn += " search_path=" + name
		}
		childDialector = postgres.Open(dsn)
	} else {
		adminDialector = gormmysql.Open(dsn)
		parsed, err := mysql.ParseDSN(dsn)
		if err != nil {
			t.Fatal("invalid MySQL test DSN")
		}
		parsed.DBName = name
		childDialector = gormmysql.Open(parsed.FormatDSN())
	}
	admin, _ := openStore(t, adminDialector, 0)
	kind := "SCHEMA"
	if dialect == "mysql" {
		kind = "DATABASE"
	}
	if err := admin.Exec("CREATE " + kind + " " + name).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		sql := "DROP " + kind + " " + name
		if dialect == "postgres" {
			sql += " CASCADE"
		}
		if err := admin.Exec(sql).Error; err != nil {
			t.Error(err)
		}
	})
	db, _ := openStore(t, childDialector, 0)
	other, _ := openStore(t, childDialector, 0)
	for _, pool := range []*gorm.DB{db, other} {
		var selected string
		query := "SELECT CURRENT_SCHEMA()"
		if dialect == "mysql" {
			query = "SELECT DATABASE()"
		}
		if err := pool.Raw(query).Scan(&selected).Error; err != nil || selected != name {
			t.Fatal("test pool did not select its owned namespace")
		}
	}
	for _, file := range []string{"000001_users", "000002_sessions", "000003_password_resets", "000004_login_attempts", "000005_email_verifications", "000006_identities", "000007_oauth_states"} {
		input, err := transactionSchemas.ReadFile("testdata/transactions/" + file + "." + dialect + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		applyTransactionSQL(t, db, string(input))
	}
	// Exercise the lifetime migration directly on stock MySQL as well as the legacy precision path.
	migrations := []string{"000001_grant_bindings", "000002_oauth_bindings"}
	if dialect == "mysql" && !lifetime {
		migrations = append(migrations, "000003_session_precision")
	}
	migrations = append(migrations, "000004_browser_sessions")
	if lifetime {
		migrations = append(migrations, "000005_session_lifetime")
	}
	for _, migration := range migrations {
		input, err := os.ReadFile("../../authgorm/migrations/" + migration + "." + dialect + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		applyTransactionSQL(t, db, string(input))
	}
	if err := db.Exec("ALTER TABLE users ADD COLUMN organization_id BIGINT NOT NULL DEFAULT 42").Error; err != nil {
		t.Fatal(err)
	}
	return db, other
}

// applyTransactionSQL executes authoritative fixture and forward inputs in their migration order.
func applyTransactionSQL(t *testing.T, db *gorm.DB, input string) {
	t.Helper()
	for _, statement := range strings.Split(input, ";") {
		if strings.TrimSpace(statement) != "" {
			if err := db.Exec(statement).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
}

// transactionAccount provisions a local test account through the real stock insert adapter.
func transactionAccount(t *testing.T, db *gorm.DB, name string) (int64, auth.LoginInput) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("Original-pass!"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	id, err := authgorm.CreateAccount(context.Background(), db, auth.NewAccount{Username: name, Email: name + "@example.test", PasswordHash: string(hash), DisplayName: name, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	return id, auth.LoginInput{Login: name, Password: "Original-pass!", UserAgent: "transaction-browser", IPAddress: "127.0.0.1"}
}

// transactionLogin uses the caller's real connection pool and the default guarded account adapter.
func transactionLogin(db *gorm.DB, bind func(*gorm.DB) authgorm.LocalAccounts) *authgorm.LocalAuthentication {
	return authgorm.NewLocalAuthentication(func() (*gorm.DB, error) { return db, nil }, bind, auth.LoginPolicy{})
}

// transactionDelivery avoids external effects while preserving grant commit-before-delivery behavior.
type transactionDelivery struct{}

// SendPasswordReset leaves delivery outside the transaction without contacting a provider.
func (transactionDelivery) SendPasswordReset(context.Context, auth.PasswordResetDelivery) error {
	return nil
}

// SendEmailVerification leaves delivery outside the transaction without contacting a provider.
func (transactionDelivery) SendEmailVerification(context.Context, auth.EmailVerificationDelivery) error {
	return nil
}

// transactionGrants binds the stock recovery adapter for the physical pool supplied by a simulated App.
func transactionGrants(db *gorm.DB, bind func(*gorm.DB) authgorm.GrantAccounts) *authgorm.Grants {
	return authgorm.NewGrants(func() (*gorm.DB, error) { return db, nil }, bind, auth.PasswordPolicy{MinLength: 8}, transactionDelivery{}, authgorm.GrantOptions{ExposeTokens: true})
}

// barrierLocal exposes precise credential-observation and account-lock checkpoints without replacing SQL behavior.
type barrierLocal struct {
	authgorm.LocalAccounts
	read, completed func()
}

// ByLogin pauses only after the real adapter has observed a credential.
func (accounts barrierLocal) ByLogin(ctx context.Context, login string) (auth.Credential, error) {
	row, err := accounts.LocalAccounts.ByLogin(ctx, login)
	if err == nil {
		accounts.read()
	}
	return row, err
}

// CompleteLogin pauses after the guarded SQL update has acquired the account write lock.
func (accounts barrierLocal) CompleteLogin(ctx context.Context, observed auth.Credential, now time.Time) (bool, error) {
	matched, err := accounts.LocalAccounts.CompleteLogin(ctx, observed, now)
	if err == nil && matched {
		accounts.completed()
	}
	return matched, err
}

// barrierGrants makes attempted reset lock acquisition visible to the login ordering test.
type barrierGrants struct {
	authgorm.GrantAccounts
	locking func()
}

// Lock retains the real database lock while exposing when the reset begins waiting for it.
func (accounts barrierGrants) Lock(ctx context.Context, id int64) (authgorm.GrantAccount, error) {
	accounts.locking()
	return accounts.GrantAccounts.Lock(ctx, id)
}

// awaitTransaction prevents a failed barrier from hanging the integration job indefinitely.
func awaitTransaction(t *testing.T, ctx context.Context, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-ctx.Done():
		t.Fatal("transaction checkpoint timed out")
	}
}

// sqlLoginReset checks both linearization orders across independent pools under each driver's actual isolation.
func sqlLoginReset(t *testing.T, db, other *gorm.DB, resetFirst bool) {
	t.Helper()
	name := "login-first"
	if resetFirst {
		name = "reset-first"
	}
	id, input := transactionAccount(t, db, name)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	paused, resume := make(chan struct{}), make(chan struct{})
	var pauseOnce, releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(resume) }) }
	defer release()
	pause := func() {
		pauseOnce.Do(func() {
			close(paused)
			select {
			case <-resume:
			case <-ctx.Done():
			}
		})
	}
	bind := func(tx *gorm.DB) authgorm.LocalAccounts {
		read, complete := func() {}, func() {}
		if resetFirst {
			read = pause
		} else {
			complete = pause
		}
		return barrierLocal{authgorm.DefaultLocalAccounts(tx), read, complete}
	}
	type outcome struct {
		result auth.LoginResult
		err    error
	}
	finished := make(chan outcome, 1)
	go func() {
		result, err := transactionLogin(db, bind).Authenticate(ctx, input)
		finished <- outcome{result, err}
	}()
	awaitTransaction(t, ctx, paused)
	locking := make(chan struct{})
	var lockOnce sync.Once
	grants := transactionGrants(other, func(tx *gorm.DB) authgorm.GrantAccounts {
		return barrierGrants{authgorm.DefaultGrantAccounts(tx), func() { lockOnce.Do(func() { close(locking) }) }}
	})
	resetDone := make(chan error, 1)
	if resetFirst {
		resetDone <- grants.ReplacePassword(ctx, id, "Replacement-pass!")
	} else {
		go func() { resetDone <- grants.ReplacePassword(ctx, id, "Replacement-pass!") }()
		awaitTransaction(t, ctx, locking)
	}
	release()
	got := <-finished
	if err := <-resetDone; err != nil {
		t.Fatal(err)
	}
	if resetFirst {
		if !errors.Is(got.err, auth.ErrInvalidCredentials) || got.result.Refresh.Encode() != "" {
			t.Fatalf("old credential survived committed reset: %v", got.err)
		}
	} else {
		if got.err != nil {
			t.Fatal(got.err)
		}
		if _, err := gormsession.New(func() (*gorm.DB, error) { return other, nil }, 0).Active(ctx, got.result.Refresh.SessionID()); !errors.Is(err, gormsession.ErrInactive) {
			t.Fatalf("reset retained login's new session: %v", err)
		}
	}
	input.Password = "Replacement-pass!"
	if _, err := transactionLogin(other, authgorm.DefaultLocalAccounts).Authenticate(ctx, input); err != nil {
		t.Fatal(err)
	}
}

// transactionConstraint installs a real failing database write scoped to this test's account or client marker.
func transactionConstraint(t *testing.T, dialect string, db *gorm.DB, name, predicate string) func() {
	t.Helper()
	if err := db.Exec("ALTER TABLE auth_sessions ADD CONSTRAINT " + name + " CHECK (" + predicate + ")").Error; err != nil {
		t.Fatal(err)
	}
	return func() {
		kind := "CONSTRAINT"
		if dialect == "mysql" {
			kind = "CHECK"
		}
		if err := db.Exec("ALTER TABLE auth_sessions DROP " + kind + " " + name).Error; err != nil {
			t.Fatal(err)
		}
	}
}

// sqlBrowserLogin observes a failed signing attempt and a successful retry from a second pool.
func sqlBrowserLogin(t *testing.T, db, other *gorm.DB) {
	t.Helper()
	id, input := transactionAccount(t, db, "browser-signing")
	login := transactionLogin(db, authgorm.DefaultLocalAccounts)
	broken := login.BrowserLogin(&session.AccessTokens{}, time.Minute)
	if name, pair, err := broken(t.Context(), input); !errors.Is(err, session.ErrInvalidAccess) || name != "" || pair != (session.TokenPair{}) {
		t.Fatalf("unexpected signer failure: %v", err)
	}
	var count int64
	if err := other.Table("auth_sessions").Where("user_id = ?", id).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("signer failure left %d sessions: %v", count, err)
	}
	if err := other.Table("users").Where("id = ? AND last_login_at IS NOT NULL", id).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("signer failure changed login time: %v", err)
	}
	signer, err := session.NewAccessTokens([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	callback := login.BrowserLogin(signer, time.Minute)
	_, pair, err := callback(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	access, err := signer.Verify(pair.AccessToken)
	if err != nil || access.AccountID != id {
		t.Fatalf("invalid retry claims: %v", err)
	}
	if err := other.Table("auth_sessions").Where("user_id = ? AND id = ?", id, access.SessionID).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("retry committed %d matching sessions: %v", count, err)
	}
}

// sqlLoginRollback checks that a real session constraint rolls account counters and the login/IP tracker back together.
func sqlLoginRollback(t *testing.T, dialect string, db *gorm.DB) {
	t.Helper()
	id, input := transactionAccount(t, db, "login-rollback")
	login := transactionLogin(db, authgorm.DefaultLocalAccounts)
	wrong := input
	wrong.Password = "wrong"
	if _, err := login.Authenticate(context.Background(), wrong); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatal(err)
	}
	drop := transactionConstraint(t, dialect, db, "reject_login_session", fmt.Sprintf("user_id <> %d", id))
	if result, err := login.Authenticate(context.Background(), input); err == nil || errors.Is(err, auth.ErrInvalidCredentials) || result.Refresh.Encode() != "" {
		t.Fatal("real session failure was hidden or published a credential")
	}
	var user struct {
		FailedLoginAttempts int
		LastLoginAt         *time.Time
		OrganizationID      int64
	}
	if err := db.Table("users").Where("id = ?", id).Take(&user).Error; err != nil {
		t.Fatal(err)
	}
	if user.FailedLoginAttempts != 1 || user.LastLoginAt != nil || user.OrganizationID != 42 {
		t.Fatal("failed session insert committed account mutations")
	}
	var attempt struct{ FailedAttempts int }
	if err := db.Table("auth_login_attempts").Where("scope = 'login' AND identifier = ? AND ip_address = ?", input.Login, input.IPAddress).Take(&attempt).Error; err != nil || attempt.FailedAttempts != 1 {
		t.Fatalf("failed session insert committed throttle clear: %v", err)
	}
	drop()
	if _, err := login.Authenticate(context.Background(), input); err != nil {
		t.Fatal(err)
	}
}

// sqlGrantClaims checks rollback after the grant claim and exactly one reset winner across pools.
func sqlGrantClaims(t *testing.T, dialect string, db, other *gorm.DB) {
	t.Helper()
	id, input := transactionAccount(t, db, "grant-rollback")
	first, second := transactionGrants(db, authgorm.DefaultGrantAccounts), transactionGrants(other, authgorm.DefaultGrantAccounts)
	ctx := context.Background()
	row, _, err := gormsession.New(func() (*gorm.DB, error) { return db, nil }, 0).Create(ctx, id, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	request, err := first.RequestPasswordReset(ctx, input.Login, auth.GrantClient{})
	if err != nil {
		t.Fatal(err)
	}
	drop := transactionConstraint(t, dialect, db, "reject_grant_revoke", fmt.Sprintf("user_id <> %d OR revoked_at IS NULL", id))
	if err := first.ResetPassword(ctx, request.Token, "Replacement-pass!"); err == nil || errors.Is(err, auth.ErrInvalidGrant) {
		t.Fatal("real revocation failure was hidden")
	}
	var user struct{ PasswordHash string }
	if err := other.Table("users").Where("id = ?", id).Take(&user).Error; err != nil {
		t.Fatal(err)
	}
	if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(input.Password)) != nil {
		t.Fatal("failed reset committed replacement password")
	}
	var grant struct{ UsedAt *time.Time }
	if err := other.Table("auth_password_resets").Where("user_id = ?", id).Take(&grant).Error; err != nil || grant.UsedAt != nil {
		t.Fatalf("failed reset consumed grant: %v", err)
	}
	drop()
	start, results := make(chan struct{}), make(chan error, 2)
	for _, store := range []*authgorm.Grants{first, second} {
		go func(store *authgorm.Grants) {
			<-start
			results <- store.ResetPassword(ctx, request.Token, "Replacement-pass!")
		}(store)
	}
	close(start)
	winners, denied := 0, 0
	for i := 0; i < 2; i++ {
		err := <-results
		if err == nil {
			winners++
		} else if errors.Is(err, auth.ErrInvalidGrant) {
			denied++
		} else {
			t.Fatal(err)
		}
	}
	if winners != 1 || denied != 1 {
		t.Fatalf("reset winners %d, denials %d", winners, denied)
	}
	if _, err := gormsession.New(func() (*gorm.DB, error) { return other, nil }, 0).Active(ctx, row.ID); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("reset failed to revoke session: %v", err)
	}
}

// transactionProvider supplies verified local test identity data without any network effects.
type transactionProvider struct {
	identity oauth.Identity
	resolve  func()
	calls    atomic.Int64
}

// Name provides a stable external namespace for each transaction test.
func (*transactionProvider) Name() string { return "sql-contract" }

// Enabled keeps provider configuration distinct from callback claim outcomes.
func (*transactionProvider) Enabled() bool { return true }

// AuthCodeURL uses the real state generator without contacting a provider.
func (*transactionProvider) AuthCodeURL(*oauth.State, string) (string, error) {
	return "https://provider.example/authorize", nil
}

// ResolveIdentity exposes a barrier after the committed claim and before local provisioning starts.
func (provider *transactionProvider) ResolveIdentity(context.Context, oauth.Callback) (oauth.Identity, error) {
	provider.calls.Add(1)
	if provider.resolve != nil {
		provider.resolve()
	}
	return provider.identity, nil
}

// transactionOAuth creates one App-scoped provider service on the supplied independent pool.
func transactionOAuth(t *testing.T, db *gorm.DB) *authgorm.OAuth {
	t.Helper()
	flows, err := authgorm.NewOAuth(func() (*gorm.DB, error) { return db, nil }, authgorm.DefaultOAuthAccounts, authgorm.OAuthOptions{AppID: "sql-contract", AllowSignup: true, CallbackURI: func(string) string { return "https://app.example/callback" }})
	if err != nil {
		t.Fatal(err)
	}
	return flows
}

// beginTransactionOAuth retains the independent browser binding required by the real state claim.
func beginTransactionOAuth(t *testing.T, flows *authgorm.OAuth, provider oauth.Provider) authgorm.OAuthCompleteInput {
	t.Helper()
	start, err := flows.Begin(context.Background(), provider, authgorm.OAuthStartInput{})
	if err != nil {
		t.Fatal(err)
	}
	return authgorm.OAuthCompleteInput{State: start.State, BrowserBinding: start.BrowserBinding, Code: "fixture-code", UserAgent: "sql-browser", IPAddress: "127.0.0.1"}
}

// sqlOAuthClaim checks that two pools cannot exchange one provider callback twice.
func sqlOAuthClaim(t *testing.T, db, other *gorm.DB) {
	t.Helper()
	first, second := transactionOAuth(t, db), transactionOAuth(t, other)
	provider := &transactionProvider{identity: oauth.Identity{Provider: "sql-contract", Subject: "claim-once", Username: "claim-once", Email: "claim-once@example.test"}}
	input := beginTransactionOAuth(t, first, provider)
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	provider.resolve = func() { close(entered); <-release }
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := first.Complete(ctx, provider, input); done <- err }()
	awaitTransaction(t, ctx, entered)
	if _, err := second.Complete(ctx, provider, input); !errors.Is(err, authgorm.ErrOAuthState) {
		t.Fatalf("state loser outcome: %v", err)
	}
	releaseOnce.Do(func() { close(release) })
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if provider.calls.Load() != 1 {
		t.Fatal("provider called more than once for one state")
	}
}

// sqlOAuthRollback uses a real constraint to roll account, identity and session writes back while keeping state consumed.
func sqlOAuthRollback(t *testing.T, dialect string, db *gorm.DB, existing bool) {
	t.Helper()
	name := "oauth-new"
	if existing {
		name = "oauth-existing"
	}
	flows := transactionOAuth(t, db)
	provider := &transactionProvider{identity: oauth.Identity{Provider: "sql-contract", Subject: name, Username: name, Email: name + "@example.test", DisplayName: "original", EmailVerified: true}}
	if existing {
		if _, err := flows.Complete(context.Background(), provider, beginTransactionOAuth(t, flows, provider)); err != nil {
			t.Fatal(err)
		}
	}
	input := beginTransactionOAuth(t, flows, provider)
	input.UserAgent = "reject-oauth"
	provider.identity.DisplayName = "must-roll-back"
	drop := transactionConstraint(t, dialect, db, "reject_oauth_session", "user_agent <> 'reject-oauth'")
	if result, err := flows.Complete(context.Background(), provider, input); err == nil || result.Login.Refresh.Encode() != "" {
		t.Fatal("failed OAuth session published local changes")
	}
	drop()
	input = beginTransactionOAuth(t, flows, provider)
	result, pair, err := flows.CompleteBrowser(t.Context(), provider, input, &session.AccessTokens{}, time.Minute, nil)
	if !errors.Is(err, session.ErrInvalidAccess) || result.AccountID != 0 || pair != (session.TokenPair{}) {
		t.Fatalf("unexpected provider signing outcome: %v", err)
	}
	if _, err := flows.Complete(t.Context(), provider, input); !errors.Is(err, authgorm.ErrOAuthState) {
		t.Fatalf("signing failure allowed callback replay: %v", err)
	}
	want := int64(0)
	if existing {
		want = 1
	}
	var count int64
	if err := db.Table("users").Where("email = ?", provider.identity.Email).Count(&count).Error; err != nil || count != want {
		t.Fatalf("OAuth rollback account count %d: %v", count, err)
	}
	if err := db.Table("auth_identities").Where("provider = ? AND provider_subject = ?", provider.Name(), name).Count(&count).Error; err != nil || count != want {
		t.Fatalf("OAuth rollback identity count %d: %v", count, err)
	}
	if existing {
		var row authgorm.OAuthIdentity
		if err := db.Where("provider = ? AND provider_subject = ?", provider.Name(), name).Take(&row).Error; err != nil || row.ProviderDisplayName != "original" {
			t.Fatalf("failed session committed identity refresh: %v", err)
		}
	}
	if _, err := flows.Complete(context.Background(), provider, input); !errors.Is(err, authgorm.ErrOAuthState) {
		t.Fatalf("failed local transaction reopened provider state: %v", err)
	}
	if _, err := flows.Complete(context.Background(), provider, beginTransactionOAuth(t, flows, provider)); err != nil {
		t.Fatalf("fresh callback could not recover: %v", err)
	}
}

// sqlOAuthSubject checks unique-subject ownership and orphan rollback when distinct valid states race.
func sqlOAuthSubject(t *testing.T, db, other *gorm.DB) {
	t.Helper()
	first, second := transactionOAuth(t, db), transactionOAuth(t, other)
	provider := &transactionProvider{identity: oauth.Identity{Provider: "sql-contract", Subject: "concurrent-subject", Username: "concurrent-subject", Email: "concurrent-subject@example.test"}}
	inputs := []authgorm.OAuthCompleteInput{beginTransactionOAuth(t, first, provider), beginTransactionOAuth(t, second, provider)}
	entered, release := make(chan struct{}, 2), make(chan struct{})
	provider.resolve = func() { entered <- struct{}{}; <-release }
	type outcome struct {
		result authgorm.OAuthResult
		err    error
	}
	done := make(chan outcome, 2)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for i, flows := range []*authgorm.OAuth{first, second} {
		go func(flows *authgorm.OAuth, input authgorm.OAuthCompleteInput) {
			result, err := flows.Complete(ctx, provider, input)
			done <- outcome{result, err}
		}(flows, inputs[i])
	}
	awaitTransaction(t, ctx, entered)
	awaitTransaction(t, ctx, entered)
	close(release)
	winners := 0
	var accountID int64
	for i := 0; i < 2; i++ {
		got := <-done
		if got.err == nil {
			winners++
			if accountID != 0 && accountID != got.result.AccountID {
				t.Fatal("provider subject acquired two owners")
			}
			accountID = got.result.AccountID
		}
	}
	if winners == 0 {
		t.Fatal("neither valid provider callback committed")
	}
	for _, table := range []string{"users", "auth_identities", "auth_sessions"} {
		query := db.Table(table)
		want := int64(1)
		switch table {
		case "users":
			query = query.Where("email = ?", provider.identity.Email)
		case "auth_identities":
			query = query.Where("provider = ? AND provider_subject = ?", provider.Name(), provider.identity.Subject)
		case "auth_sessions":
			query = query.Where("user_id = ?", accountID)
			want = int64(winners)
		}
		var count int64
		if err := query.Count(&count).Error; err != nil || count != want {
			t.Fatalf("concurrent OAuth %s rows %d, want %d: %v", table, count, want, err)
		}
	}
	t.Logf("distinct valid callbacks: %d committed, %d rolled back; one owner and no orphan accounts", winners, 2-winners)
}

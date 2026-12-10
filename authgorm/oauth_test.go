package authgorm_test

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/session/gormsession"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// offlineOAuthProvider records the state-bound callback without external network or secrets.
type offlineOAuthProvider struct {
	name               string
	identity           oauth.Identity
	resolve            func(context.Context, oauth.Callback) (oauth.Identity, error)
	authorizationError error
	disabled           bool
	calls              atomic.Int64
}

// Name preserves the provider identifier used by persisted external identities.
func (provider *offlineOAuthProvider) Name() string {
	if provider.name != "" {
		return provider.name
	}
	return "offline"
}

// Enabled lets tests verify missing-provider configuration before state is touched.
func (provider *offlineOAuthProvider) Enabled() bool { return !provider.disabled }

// AuthCodeURL makes PKCE and nonce available for assertions through a deterministic fake URL.
func (provider *offlineOAuthProvider) AuthCodeURL(state *oauth.State, redirectURI string) (string, error) {
	if provider.authorizationError != nil {
		return "", provider.authorizationError
	}
	values := url.Values{"state": {state.State}, "verifier": {state.CodeVerifier}, "nonce": {state.Nonce}, "redirect_uri": {redirectURI}}
	return "https://provider.example/authorize?" + values.Encode(), nil
}

// ResolveIdentity supplies only the provider's verified identity and exposes the precise exchange checkpoint.
func (provider *offlineOAuthProvider) ResolveIdentity(ctx context.Context, callback oauth.Callback) (oauth.Identity, error) {
	provider.calls.Add(1)
	if provider.resolve != nil {
		return provider.resolve(ctx, callback)
	}
	return provider.identity, nil
}

// seedOAuthTables starts with the actual legacy column layout, including its provider-subject unique key.
func seedOAuthTables(t *testing.T, db *gorm.DB, custom bool) {
	t.Helper()
	accountTable, key := "users", "id"
	accountSQL := `CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL DEFAULT '', display_name TEXT NOT NULL DEFAULT '', avatar_url TEXT NOT NULL DEFAULT '', active BOOLEAN NOT NULL DEFAULT true, email_verified_at DATETIME, last_login_at DATETIME, last_seen_at DATETIME, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, project_field TEXT NOT NULL DEFAULT 'preserved')`
	if custom {
		accountTable, key = "members", "account_id"
		accountSQL = `CREATE TABLE members (account_id INTEGER PRIMARY KEY AUTOINCREMENT, handle TEXT UNIQUE NOT NULL, recovery_address TEXT UNIQUE NOT NULL, enabled BOOLEAN NOT NULL, has_local BOOLEAN NOT NULL DEFAULT false, organization_id INTEGER NOT NULL, verified_at DATETIME, login_at DATETIME)`
	}
	statements := []string{accountSQL,
		fmt.Sprintf(`CREATE TABLE auth_sessions (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES %s(%s), refresh_token_hash TEXT NOT NULL, refresh_rotated_at DATETIME, expires_at DATETIME NOT NULL, revoked_at DATETIME, last_seen_at DATETIME, user_agent TEXT NOT NULL DEFAULT '', ip_address TEXT NOT NULL DEFAULT '', created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)`, accountTable, key),
		fmt.Sprintf(`CREATE TABLE auth_identities (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES %s(%s), provider TEXT NOT NULL, provider_subject TEXT NOT NULL, provider_email TEXT NOT NULL DEFAULT '', provider_email_verified BOOLEAN NOT NULL DEFAULT false, provider_username TEXT NOT NULL DEFAULT '', provider_display_name TEXT NOT NULL DEFAULT '', provider_avatar_url TEXT NOT NULL DEFAULT '', last_login_at DATETIME, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(provider,provider_subject))`, accountTable, key),
		fmt.Sprintf(`CREATE TABLE auth_oauth_states (id INTEGER PRIMARY KEY AUTOINCREMENT, provider TEXT NOT NULL, state TEXT UNIQUE NOT NULL, code_verifier TEXT NOT NULL, nonce TEXT NOT NULL DEFAULT '', link_user_id INTEGER REFERENCES %s(%s), redirect_to TEXT NOT NULL DEFAULT '', expires_at DATETIME NOT NULL, used_at DATETIME, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)`, accountTable, key),
	}
	for _, statement := range statements {
		if err := db.Exec(statement).Error; err != nil {
			t.Fatal(err)
		}
	}
}

// migrateOAuth applies the shipped optional forward migration to the legacy state table.
func migrateOAuth(t *testing.T, db *gorm.DB) {
	t.Helper()
	raw, err := os.ReadFile("migrations/000002_oauth_bindings.sqlite.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range strings.Split(string(raw), ";") {
		if strings.TrimSpace(statement) != "" {
			if err := db.Exec(statement).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
}

// oauthOptions scopes each fixture to one trusted App callback independent of browser return URLs.
func oauthOptions() authgorm.OAuthOptions {
	return authgorm.OAuthOptions{AppID: "test-app", CallbackURI: func(provider string) string { return "https://app.example/auth/" + provider + "/callback" }, AllowSignup: true}
}

// oauthFor binds one simulated App instance to its own SQLite connection pool.
func oauthFor(t *testing.T, db *gorm.DB, options authgorm.OAuthOptions) *authgorm.OAuth {
	t.Helper()
	flows, err := authgorm.NewOAuth(func() (*gorm.DB, error) { return db, nil }, authgorm.DefaultOAuthAccounts, options)
	if err != nil {
		t.Fatal(err)
	}
	return flows
}

// newOAuthFixture supplies isolated migrated storage and an offline provider.
func newOAuthFixture(t *testing.T) (*gorm.DB, *authgorm.OAuth, *offlineOAuthProvider) {
	t.Helper()
	db := openGrantDB(t, filepath.Join(t.TempDir(), "oauth.db"))
	seedOAuthTables(t, db, false)
	migrateOAuth(t, db)
	return db, oauthFor(t, db, oauthOptions()), &offlineOAuthProvider{identity: oauth.Identity{Provider: "offline", Subject: "subject", Email: "alice@example.com", EmailVerified: true, Username: "alice", DisplayName: "Alice"}}
}

// startOAuth keeps the fixture's browser binding with the initiating flow.
func startOAuth(t *testing.T, flows *authgorm.OAuth, provider oauth.Provider, link *auth.Principal) authgorm.OAuthStart {
	t.Helper()
	start, err := flows.Begin(context.Background(), provider, authgorm.OAuthStartInput{RedirectTo: "/account", Link: link})
	if err != nil {
		t.Fatal(err)
	}
	return start
}

// completeOAuthInput preserves all flow-specific callback bindings without exposing temporary credentials.
func completeOAuthInput(start authgorm.OAuthStart) authgorm.OAuthCompleteInput {
	return authgorm.OAuthCompleteInput{State: start.State, Code: "authorization-code", BrowserBinding: start.BrowserBinding, UserAgent: "test-browser", IPAddress: "127.0.0.1"}
}

// oauthCount reads committed rows so rollback and duplicate-account assertions observe real storage.
func oauthCount(t *testing.T, db *gorm.DB, table string) int64 {
	t.Helper()
	var count int64
	if err := db.Table(table).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	return count
}

// seedOAuthLocal adds an existing account and a verified local session for explicit linking.
func seedOAuthLocal(t *testing.T, db *gorm.DB, id int64, email string, localPassword bool) auth.Principal {
	t.Helper()
	hash := ""
	if localPassword {
		value, err := bcrypt.GenerateFromPassword([]byte("password"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		hash = string(value)
	}
	if err := db.Table("users").Create(map[string]any{"id": id, "username": fmt.Sprintf("local%d", id), "email": email, "password_hash": hash, "active": true}).Error; err != nil {
		t.Fatal(err)
	}
	store := gormsession.New(func() (*gorm.DB, error) { return db, nil }, 0)
	row, _, err := store.Create(context.Background(), id, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	return auth.Principal{AccountID: id, SessionID: row.ID}
}

// TestOAuthStateMigrationInvalidatesUnboundLegacyFlows preserves other state while requiring authorization reissue.
func TestOAuthStateMigrationInvalidatesUnboundLegacyFlows(t *testing.T) {
	db := openGrantDB(t, filepath.Join(t.TempDir(), "legacy.db"))
	seedOAuthTables(t, db, false)
	if err := db.Exec("INSERT INTO auth_oauth_states(provider,state,code_verifier,nonce,expires_at) VALUES('offline','legacy','verifier','nonce',?)", time.Now().Add(time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	migrateOAuth(t, db)
	var row struct {
		UsedAt                                                *time.Time
		BrowserBindingHash, AppID, CallbackURI, LinkSessionID string
	}
	if err := db.Table("auth_oauth_states").Where("state = ?", "legacy").Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.UsedAt == nil || row.BrowserBindingHash != "" || row.AppID != "" || row.CallbackURI != "" || row.LinkSessionID != "" {
		t.Fatal("legacy flow was revived or invented binding evidence")
	}
}

// TestOAuthProviderExchangeRunsAfterClaimOutsideTransaction verifies all callback bindings and atomic successful creation.
func TestOAuthProviderExchangeRunsAfterClaimOutsideTransaction(t *testing.T) {
	db, flows, provider := newOAuthFixture(t)
	start := startOAuth(t, flows, provider, nil)
	parsed, err := url.Parse(start.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	params := parsed.Query()
	if params.Get("state") != start.State || params.Get("verifier") == "" || params.Get("nonce") == "" || strings.Contains(start.AuthorizationURL, start.BrowserBinding) {
		t.Fatal("missing independent state bindings")
	}
	provider.resolve = func(ctx context.Context, callback oauth.Callback) (oauth.Identity, error) {
		if callback.State != start.State || callback.Code != "authorization-code" || callback.CodeVerifier != params.Get("verifier") || callback.Nonce != params.Get("nonce") || callback.RedirectURI != "https://app.example/auth/offline/callback" {
			t.Error("stored callback bindings changed")
		}
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		// The pool permits one connection. This query would time out if the provider ran inside a transaction.
		var count int64
		if err := db.WithContext(ctx).Table("auth_oauth_states").Where("state = ? AND used_at IS NOT NULL AND browser_binding_hash != ?", start.State, start.BrowserBinding).Count(&count).Error; err != nil || count != 1 {
			t.Fatalf("provider called before committed state claim: %v", err)
		}
		return provider.identity, nil
	}
	result, err := flows.Complete(context.Background(), provider, completeOAuthInput(start))
	if err != nil {
		t.Fatal(err)
	}
	if !result.Created || result.Linked || result.AccountID <= 0 || result.Identity.Provider != "offline" || result.Identity.ProviderSubject != "subject" || result.Login.Refresh.Encode() == "" || result.Login.AccountID != result.AccountID || result.RedirectTo != "/account" {
		t.Fatal("incomplete committed OAuth result")
	}
	for _, table := range []string{"users", "auth_identities", "auth_sessions"} {
		if count := oauthCount(t, db, table); count != 1 {
			t.Fatalf("%s rows=%d", table, count)
		}
	}
	var user struct {
		PasswordHash, ProjectField string
		EmailVerifiedAt            *time.Time
	}
	if err := db.Table("users").Where("id = ?", result.AccountID).Take(&user).Error; err != nil {
		t.Fatal(err)
	}
	if user.ProjectField != "preserved" || user.EmailVerifiedAt == nil || user.PasswordHash != "" {
		t.Fatal("provider enrollment lost domain fields or created a usable password")
	}
	if _, err := flows.Complete(context.Background(), provider, completeOAuthInput(start)); !errors.Is(err, authgorm.ErrOAuthState) || provider.calls.Load() != 1 {
		t.Fatal("state replay exchanged provider code")
	}
}

// TestOAuthStateScopesRejectBeforeProvider covers browser, App, provider, callback, PKCE, nonce, expiry and use binding.
func TestOAuthStateScopesRejectBeforeProvider(t *testing.T) {
	for _, mode := range []string{"browser", "app", "provider", "callback", "expired", "used", "pkce", "nonce", "missing", "code", "empty-browser"} {
		t.Run(mode, func(t *testing.T) {
			db, flows, provider := newOAuthFixture(t)
			start := startOAuth(t, flows, provider, nil)
			input := completeOAuthInput(start)
			switch mode {
			case "browser":
				input.BrowserBinding = strings.Repeat("wrong", 10)
			case "app":
				options := oauthOptions()
				options.AppID = "another-app"
				flows = oauthFor(t, db, options)
			case "provider":
				provider.name = "other"
			case "callback":
				options := oauthOptions()
				options.CallbackURI = func(string) string { return "https://other-app/callback" }
				flows = oauthFor(t, db, options)
			case "expired":
				db.Table("auth_oauth_states").Where("state = ?", start.State).Update("expires_at", time.Now().Add(-time.Minute))
			case "used":
				db.Table("auth_oauth_states").Where("state = ?", start.State).Update("used_at", time.Now())
			case "pkce":
				db.Table("auth_oauth_states").Where("state = ?", start.State).Update("code_verifier", "")
			case "nonce":
				db.Table("auth_oauth_states").Where("state = ?", start.State).Update("nonce", "")
			case "missing":
				input.State = "missing"
			case "code":
				input.Code = " "
			case "empty-browser":
				input.BrowserBinding = ""
			}
			if _, err := flows.Complete(context.Background(), provider, input); !errors.Is(err, authgorm.ErrOAuthState) {
				t.Fatalf("state scope error: %v", err)
			}
			if provider.calls.Load() != 0 || oauthCount(t, db, "users") != 0 {
				t.Fatal("invalid scope reached provider or account creation")
			}
		})
	}
}

// TestOAuthProviderFailureConsumesStateWithoutAccountWrites requires a new flow after a failed external exchange.
func TestOAuthProviderFailureConsumesStateWithoutAccountWrites(t *testing.T) {
	db, flows, provider := newOAuthFixture(t)
	start := startOAuth(t, flows, provider, nil)
	target := errors.New("provider unavailable")
	provider.resolve = func(context.Context, oauth.Callback) (oauth.Identity, error) { return oauth.Identity{}, target }
	if _, err := flows.Complete(nil, provider, completeOAuthInput(start)); !errors.Is(err, target) {
		t.Fatal(err)
	}
	if _, err := flows.Complete(nil, provider, completeOAuthInput(start)); !errors.Is(err, authgorm.ErrOAuthState) {
		t.Fatal("failed provider state was reopened")
	}
	if provider.calls.Load() != 1 || oauthCount(t, db, "users") != 0 || oauthCount(t, db, "auth_identities") != 0 {
		t.Fatal("failed exchange created local records")
	}
}

// TestOAuthAdmissionAndStableSubjectLogin separates signup admission from existing linked account login.
func TestOAuthAdmissionAndStableSubjectLogin(t *testing.T) {
	db, flows, provider := newOAuthFixture(t)
	result, err := flows.Complete(nil, provider, completeOAuthInput(startOAuth(t, flows, provider, nil)))
	if err != nil {
		t.Fatal(err)
	}
	options := oauthOptions()
	options.AllowSignup = false
	closed := oauthFor(t, db, options)
	provider.identity.Email = "changed@example.com"
	provider.identity.DisplayName = "Current Provider Name"
	again, err := closed.Complete(nil, provider, completeOAuthInput(startOAuth(t, closed, provider, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if again.Created || again.AccountID != result.AccountID || again.Identity.ProviderEmail != "changed@example.com" || oauthCount(t, db, "users") != 1 {
		t.Fatal("subject login was replaced with email-based provisioning")
	}
	provider.identity.Subject = "new-subject"
	if _, err := closed.Complete(nil, provider, completeOAuthInput(startOAuth(t, closed, provider, nil))); !errors.Is(err, authgorm.ErrOAuthSignupDisabled) {
		t.Fatalf("new account admission: %v", err)
	}
	if err := db.Table("users").Where("id = ?", result.AccountID).Update("active", false).Error; err != nil {
		t.Fatal(err)
	}
	provider.identity.Subject = "subject"
	if _, err := closed.Complete(nil, provider, completeOAuthInput(startOAuth(t, closed, provider, nil))); !errors.Is(err, authgorm.ErrOAuthUnauthorized) {
		t.Fatalf("inactive linked account signed in: %v", err)
	}
}

// TestOAuthEmailCollisionRequiresExplicitAuthenticatedLink never treats provider email equality as account ownership.
func TestOAuthEmailCollisionRequiresExplicitAuthenticatedLink(t *testing.T) {
	db, flows, provider := newOAuthFixture(t)
	principal := seedOAuthLocal(t, db, 1, "alice@example.com", true)
	if _, err := flows.Complete(nil, provider, completeOAuthInput(startOAuth(t, flows, provider, nil))); !errors.Is(err, authgorm.ErrOAuthLinkRequired) {
		t.Fatalf("shared email auto-linked: %v", err)
	}
	start := startOAuth(t, flows, provider, &principal)
	input := completeOAuthInput(start)
	input.Principal = principal
	result, err := flows.Complete(nil, provider, input)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Linked || result.Created || result.AccountID != principal.AccountID || result.Login.Refresh.Encode() != "" || oauthCount(t, db, "users") != 1 || oauthCount(t, db, "auth_sessions") != 1 {
		t.Fatal("explicit linking changed account or browser session")
	}
	rows, err := flows.Identities(nil, principal)
	if err != nil || len(rows) != 1 {
		t.Fatalf("linked identities: %v", err)
	}
	var row struct {
		EmailVerifiedAt *time.Time
		ProjectField    string
	}
	if err := db.Table("users").Where("id = 1").Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.EmailVerifiedAt == nil || row.ProjectField != "preserved" {
		t.Fatal("link verification lost domain data")
	}
	if err := flows.Unlink(nil, principal, "offline", "subject"); err != nil {
		t.Fatal(err)
	}
	if oauthCount(t, db, "auth_identities") != 0 {
		t.Fatal("usable local method did not permit unlink")
	}
}

// TestOAuthLinkRequiresOriginalAccountAndSession rejects swapped principals before code exchange and rechecks revocation.
func TestOAuthLinkRequiresOriginalAccountAndSession(t *testing.T) {
	for _, mode := range []string{"no-principal", "other-account", "other-session", "revoked", "inactive", "foreign-session"} {
		t.Run(mode, func(t *testing.T) {
			db, flows, provider := newOAuthFixture(t)
			principal := seedOAuthLocal(t, db, 1, "local@example.com", true)
			other := seedOAuthLocal(t, db, 2, "other@example.com", true)
			start := startOAuth(t, flows, provider, &principal)
			input := completeOAuthInput(start)
			input.Principal = principal
			switch mode {
			case "no-principal":
				input.Principal = auth.Principal{}
			case "other-account":
				input.Principal = other
			case "other-session":
				input.Principal.SessionID = other.SessionID
			case "revoked":
				db.Table("auth_sessions").Where("id = ?", principal.SessionID).Update("revoked_at", time.Now())
			case "inactive":
				db.Table("users").Where("id = 1").Update("active", false)
			case "foreign-session":
				db.Table("auth_sessions").Where("id = ?", principal.SessionID).Update("user_id", other.AccountID)
			}
			_, err := flows.Complete(nil, provider, input)
			if err == nil || (!errors.Is(err, authgorm.ErrOAuthState) && !errors.Is(err, authgorm.ErrOAuthUnauthorized)) {
				t.Fatalf("link principal accepted: %v", err)
			}
			if oauthCount(t, db, "auth_identities") != 0 {
				t.Fatal("invalid link principal created identity")
			}
			if (mode == "no-principal" || mode == "other-account" || mode == "other-session") && provider.calls.Load() != 0 {
				t.Fatal("swapped principal reached provider")
			}
		})
	}
}

// TestOAuthSubjectCannotBeTransferred preserves unique external identity ownership across explicit links.
func TestOAuthSubjectCannotBeTransferred(t *testing.T) {
	db, flows, provider := newOAuthFixture(t)
	first := seedOAuthLocal(t, db, 1, "first@example.com", true)
	second := seedOAuthLocal(t, db, 2, "second@example.com", true)
	for index, principal := range []auth.Principal{first, first, second} {
		start := startOAuth(t, flows, provider, &principal)
		input := completeOAuthInput(start)
		input.Principal = principal
		result, err := flows.Complete(nil, provider, input)
		if index == 2 {
			if !errors.Is(err, authgorm.ErrOAuthAlreadyLinked) {
				t.Fatalf("subject transferred: %v", err)
			}
		} else if err != nil || result.AccountID != first.AccountID {
			t.Fatalf("idempotent explicit link: %v", err)
		}
	}
	if oauthCount(t, db, "auth_identities") != 1 {
		t.Fatal("duplicate provider linkage")
	}
	if err := flows.Unlink(nil, second, "offline", "subject"); !errors.Is(err, authgorm.ErrOAuthUnauthorized) {
		t.Fatalf("foreign unlink: %v", err)
	}
	if err := flows.Unlink(nil, first, "offline", "missing"); !errors.Is(err, authgorm.ErrOAuthIdentityNotFound) {
		t.Fatalf("missing unlink: %v", err)
	}
}

// TestOAuthPersistenceFailureRollsBackProvisioning prevents orphan accounts or refreshed metadata after failed sessions.
func TestOAuthPersistenceFailureRollsBackProvisioning(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprintf("existing=%v", existing), func(t *testing.T) {
			db, flows, provider := newOAuthFixture(t)
			if existing {
				if _, err := flows.Complete(nil, provider, completeOAuthInput(startOAuth(t, flows, provider, nil))); err != nil {
					t.Fatal(err)
				}
			}
			start := startOAuth(t, flows, provider, nil)
			provider.identity.DisplayName = "must roll back"
			target := errors.New("session persistence unavailable")
			if err := db.Callback().Create().Before("gorm:create").Register("test:oauth_session_failure", func(tx *gorm.DB) {
				if tx.Statement.Table == "auth_sessions" {
					tx.AddError(target)
				}
			}); err != nil {
				t.Fatal(err)
			}
			defer db.Callback().Create().Remove("test:oauth_session_failure")
			if _, err := flows.Complete(nil, provider, completeOAuthInput(start)); !errors.Is(err, target) {
				t.Fatalf("session failure lost: %v", err)
			}
			want := int64(0)
			if existing {
				want = 1
			}
			for _, table := range []string{"users", "auth_identities", "auth_sessions"} {
				if count := oauthCount(t, db, table); count != want {
					t.Fatalf("failed session left %s rows=%d", table, count)
				}
			}
			if existing {
				var row authgorm.OAuthIdentity
				if err := db.First(&row).Error; err != nil {
					t.Fatal(err)
				}
				if row.ProviderDisplayName != "Alice" {
					t.Fatal("identity refresh committed without session")
				}
			}
			if _, err := flows.Complete(nil, provider, completeOAuthInput(start)); !errors.Is(err, authgorm.ErrOAuthState) {
				t.Fatal("persistence failure reopened state")
			}
		})
	}
}

// TestOAuthConcurrentStateClaimCallsProviderOnce exercises independent App pools sharing one database.
func TestOAuthConcurrentStateClaimCallsProviderOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "concurrent.db")
	firstDB := openGrantDB(t, path)
	secondDB := openGrantDB(t, path)
	seedOAuthTables(t, firstDB, false)
	migrateOAuth(t, firstDB)
	first, second := oauthFor(t, firstDB, oauthOptions()), oauthFor(t, secondDB, oauthOptions())
	provider := &offlineOAuthProvider{identity: oauth.Identity{Provider: "offline", Subject: "subject", Email: "alice@example.com"}}
	start := startOAuth(t, first, provider, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	provider.resolve = func(context.Context, oauth.Callback) (oauth.Identity, error) {
		close(entered)
		<-release
		return provider.identity, nil
	}
	done := make(chan error, 1)
	go func() { _, err := first.Complete(nil, provider, completeOAuthInput(start)); done <- err }()
	<-entered
	_, loser := second.Complete(nil, provider, completeOAuthInput(start))
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !errors.Is(loser, authgorm.ErrOAuthState) || provider.calls.Load() != 1 {
		t.Fatalf("duplicate exchange: %v", loser)
	}
	if oauthCount(t, firstDB, "users") != 1 || oauthCount(t, firstDB, "auth_identities") != 1 || oauthCount(t, firstDB, "auth_sessions") != 1 {
		t.Fatal("concurrent state claim created duplicates")
	}
}

// TestOAuthConcurrentCallbacksProvisionOneAccount lets separate valid flows resolve the same verified subject concurrently.
func TestOAuthConcurrentCallbacksProvisionOneAccount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "provision.db")
	firstDB := openGrantDB(t, path)
	secondDB := openGrantDB(t, path)
	seedOAuthTables(t, firstDB, false)
	migrateOAuth(t, firstDB)
	first, second := oauthFor(t, firstDB, oauthOptions()), oauthFor(t, secondDB, oauthOptions())
	provider := &offlineOAuthProvider{identity: oauth.Identity{Provider: "offline", Subject: "subject", Email: "alice@example.com"}}
	starts := []authgorm.OAuthStart{startOAuth(t, first, provider, nil), startOAuth(t, second, provider, nil)}
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	provider.resolve = func(context.Context, oauth.Callback) (oauth.Identity, error) {
		entered <- struct{}{}
		<-release
		return provider.identity, nil
	}
	results := make(chan authgorm.OAuthResult, 2)
	failures := make(chan error, 2)
	for index, flows := range []*authgorm.OAuth{first, second} {
		go func(flows *authgorm.OAuth, start authgorm.OAuthStart) {
			result, err := flows.Complete(nil, provider, completeOAuthInput(start))
			results <- result
			failures <- err
		}(flows, starts[index])
	}
	<-entered
	<-entered
	close(release)
	one, two := <-results, <-results
	for index := 0; index < 2; index++ {
		if err := <-failures; err != nil {
			t.Fatal(err)
		}
	}
	if one.AccountID != two.AccountID || one.Created == two.Created || oauthCount(t, firstDB, "users") != 1 || oauthCount(t, firstDB, "auth_identities") != 1 || oauthCount(t, firstDB, "auth_sessions") != 2 {
		t.Fatal("concurrent valid callbacks created orphan or duplicate accounts")
	}
}

// TestOAuthConcurrentUnlinkRetainsLastMethod serializes method-count checks under the same account lock.
func TestOAuthConcurrentUnlinkRetainsLastMethod(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unlink.db")
	firstDB := openGrantDB(t, path)
	secondDB := openGrantDB(t, path)
	seedOAuthTables(t, firstDB, false)
	migrateOAuth(t, firstDB)
	first, second := oauthFor(t, firstDB, oauthOptions()), oauthFor(t, secondDB, oauthOptions())
	provider := &offlineOAuthProvider{identity: oauth.Identity{Provider: "offline", Subject: "one", Email: "alice@example.com"}}
	login, err := first.Complete(nil, provider, completeOAuthInput(startOAuth(t, first, provider, nil)))
	if err != nil {
		t.Fatal(err)
	}
	principal := auth.Principal{AccountID: login.AccountID, SessionID: login.Login.Refresh.SessionID()}
	provider.identity.Subject = "two"
	start := startOAuth(t, first, provider, &principal)
	input := completeOAuthInput(start)
	input.Principal = principal
	if _, err := first.Complete(nil, provider, input); err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	results := make(chan error, 2)
	for index, flows := range []*authgorm.OAuth{first, second} {
		go func(flows *authgorm.OAuth, subject string) {
			<-gate
			results <- flows.Unlink(nil, principal, "offline", subject)
		}(flows, []string{"one", "two"}[index])
	}
	close(gate)
	successes, denials := 0, 0
	for index := 0; index < 2; index++ {
		err := <-results
		if err == nil {
			successes++
		} else if errors.Is(err, authgorm.ErrOAuthLastAuthMethod) {
			denials++
		} else {
			t.Fatal(err)
		}
	}
	if successes != 1 || denials != 1 || oauthCount(t, firstDB, "auth_identities") != 1 {
		t.Fatal("concurrent unlink removed the last method")
	}
}

// TestOAuthConfigurationAndBeginFailures rejects invalid scope or link authentication before persisting state.
func TestOAuthConfigurationAndBeginFailures(t *testing.T) {
	db, flows, provider := newOAuthFixture(t)
	open := func() (*gorm.DB, error) { return db, nil }
	for _, options := range []authgorm.OAuthOptions{{}, {AppID: "app"}, {CallbackURI: func(string) string { return "https://app/callback" }}} {
		if _, err := authgorm.NewOAuth(open, authgorm.DefaultOAuthAccounts, options); !errors.Is(err, oauth.ErrInvalidConfig) {
			t.Fatal("accepted incomplete trusted App scope")
		}
	}
	principal := seedOAuthLocal(t, db, 1, "local@example.com", true)
	for _, invalid := range []auth.Principal{{}, {AccountID: 1}, {AccountID: 99, SessionID: principal.SessionID}, {AccountID: 1, SessionID: "missing"}} {
		if _, err := flows.Begin(nil, provider, authgorm.OAuthStartInput{Link: &invalid}); !errors.Is(err, authgorm.ErrOAuthUnauthorized) {
			t.Fatalf("invalid linking principal: %v", err)
		}
	}
	target := errors.New("database unavailable")
	failed, err := authgorm.NewOAuth(func() (*gorm.DB, error) { return nil, target }, authgorm.DefaultOAuthAccounts, oauthOptions())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := failed.Begin(nil, provider, authgorm.OAuthStartInput{}); !errors.Is(err, target) {
		t.Fatal("begin swallowed open failure")
	}
	if _, err := failed.Complete(nil, provider, authgorm.OAuthCompleteInput{}); !errors.Is(err, target) {
		t.Fatal("callback swallowed open failure")
	}
	if _, err := failed.Identities(nil, principal); !errors.Is(err, target) {
		t.Fatal("list swallowed open failure")
	}
	if err := failed.Unlink(nil, principal, "offline", "subject"); !errors.Is(err, target) {
		t.Fatal("unlink swallowed open failure")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := flows.Begin(ctx, provider, authgorm.OAuthStartInput{}); !errors.Is(err, context.Canceled) {
		t.Fatal("begin swallowed cancellation")
	}
	if _, err := flows.Complete(ctx, provider, authgorm.OAuthCompleteInput{}); !errors.Is(err, context.Canceled) {
		t.Fatal("callback swallowed cancellation")
	}
	provider.disabled = true
	if _, err := flows.Begin(nil, provider, authgorm.OAuthStartInput{}); !errors.Is(err, oauth.ErrDisabled) {
		t.Fatal("disabled provider started")
	}
	if _, err := flows.Complete(nil, provider, authgorm.OAuthCompleteInput{}); !errors.Is(err, oauth.ErrDisabled) {
		t.Fatal("disabled provider completed")
	}
	provider.disabled = false
	provider.authorizationError = target
	if _, err := flows.Begin(nil, provider, authgorm.OAuthStartInput{}); !errors.Is(err, target) {
		t.Fatal("authorization failure swallowed")
	}
	provider.authorizationError = nil
	options := oauthOptions()
	options.CallbackURI = func(string) string { return "" }
	empty := oauthFor(t, db, options)
	if _, err := empty.Begin(nil, provider, authgorm.OAuthStartInput{}); !errors.Is(err, oauth.ErrInvalidConfig) {
		t.Fatal("empty trusted callback accepted")
	}
	for _, redirect := range []string{"", "https://other-app/", "//other-app/", "/\\other-app", "/account\r\ninvalid"} {
		start, err := flows.Begin(nil, provider, authgorm.OAuthStartInput{RedirectTo: redirect})
		if err != nil {
			t.Fatal(err)
		}
		var row struct{ RedirectTo string }
		if err := db.Table("auth_oauth_states").Where("state = ?", start.State).Take(&row).Error; err != nil {
			t.Fatal(err)
		}
		if row.RedirectTo != "/api/v1/auth/me" {
			t.Fatal("browser return URL changed trusted redirect policy")
		}
	}
}

// TestOAuthInvalidProviderIdentityNeverProvisions rejects mismatched provider identifiers or missing subjects.
func TestOAuthInvalidProviderIdentityNeverProvisions(t *testing.T) {
	for _, identity := range []oauth.Identity{{Provider: "other", Subject: "subject"}, {Provider: "offline", Subject: " "}} {
		db, flows, provider := newOAuthFixture(t)
		provider.identity = identity
		if _, err := flows.Complete(nil, provider, completeOAuthInput(startOAuth(t, flows, provider, nil))); !errors.Is(err, oauth.ErrInvalidIdentity) {
			t.Fatal("accepted mismatched verified identity")
		}
		if oauthCount(t, db, "users") != 0 {
			t.Fatal("invalid provider identity created account")
		}
	}
}

// TestOAuthStockFallbackNamesAndAddressesPreserveExistingAccounts exercises bounded generated-field collision handling.
func TestOAuthStockFallbackNamesAndAddressesPreserveExistingAccounts(t *testing.T) {
	db, flows, provider := newOAuthFixture(t)
	provider.identity.Email = ""
	provider.identity.EmailVerified = true
	provider.identity.Username = " ALICE!! "
	provider.identity.DisplayName = ""
	for _, subject := range []string{"subject", "subject?", "subject!"} {
		provider.identity.Subject = subject
		result, err := flows.Complete(nil, provider, completeOAuthInput(startOAuth(t, flows, provider, nil)))
		if err != nil {
			t.Fatal(err)
		}
		if result.Identity.ProviderEmailVerified {
			t.Fatal("missing provider email treated as verified")
		}
	}
	var rows []struct {
		Username, Email string
		EmailVerifiedAt *time.Time
	}
	if err := db.Table("users").Order("id").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	expectedUsernames := []string{"alice", "alice_offline", "alice_2"}
	expectedEmails := []string{"offline_subject@offline.oauth.invalid", "offline_subject_1@offline.oauth.invalid", "offline_subject_2@offline.oauth.invalid"}
	for index, row := range rows {
		if row.Username != expectedUsernames[index] || row.Email != expectedEmails[index] || row.EmailVerifiedAt != nil {
			t.Fatalf("fallback row %d username=%s email=%s", index, row.Username, row.Email)
		}
	}
	provider.identity.Username = ""
	provider.identity.Subject = "display-fallback"
	provider.identity.DisplayName = "Name From Provider"
	result, err := flows.Complete(nil, provider, completeOAuthInput(startOAuth(t, flows, provider, nil)))
	if err != nil || result.Login.Username != "name_from_provider" {
		t.Fatalf("display name fallback: %v", err)
	}
	provider.identity.Subject = "subject-fallback"
	provider.identity.DisplayName = ""
	result, err = flows.Complete(nil, provider, completeOAuthInput(startOAuth(t, flows, provider, nil)))
	if err != nil || result.Login.Username != "offline_subject_fallback" {
		t.Fatalf("subject fallback: %v", err)
	}
}

// TestOAuthStorageFailuresRemainOperational distinguishes state and account infrastructure failures from invalid credentials.
func TestOAuthStorageFailuresRemainOperational(t *testing.T) {
	for _, mode := range []string{"state-create", "claim-update", "claim-read", "identity-read", "account-create", "account-lock", "identity-refresh", "identity-list", "identity-delete", "identity-count", "zero-insert", "zero-refresh", "zero-delete"} {
		t.Run(mode, func(t *testing.T) {
			db, flows, provider := newOAuthFixture(t)
			var principal auth.Principal
			existing := mode == "identity-refresh" || mode == "identity-list" || mode == "identity-delete" || mode == "identity-count" || mode == "zero-refresh" || mode == "zero-delete"
			if existing {
				principal = seedOAuthLocal(t, db, 1, "local@example.com", true)
				start := startOAuth(t, flows, provider, &principal)
				input := completeOAuthInput(start)
				input.Principal = principal
				if _, err := flows.Complete(nil, provider, input); err != nil {
					t.Fatal(err)
				}
			}
			start := startOAuth(t, flows, provider, nil)
			target := errors.New("oauth database unavailable")
			if err := db.Callback().Create().Before("gorm:create").Register("test:oauth_create_failure", func(tx *gorm.DB) {
				if mode == "state-create" && tx.Statement.Table == "auth_oauth_states" || mode == "account-create" && tx.Statement.Table == "users" {
					tx.AddError(target)
				}
			}); err != nil {
				t.Fatal(err)
			}
			defer db.Callback().Create().Remove("test:oauth_create_failure")
			if err := db.Callback().Create().After("gorm:create").Register("test:oauth_zero_insert", func(tx *gorm.DB) {
				if mode == "zero-insert" && tx.Statement.Table == "auth_identities" {
					tx.RowsAffected = 0
				}
			}); err != nil {
				t.Fatal(err)
			}
			defer db.Callback().Create().Remove("test:oauth_zero_insert")
			if err := db.Callback().Query().Before("gorm:query").Register("test:oauth_query_failure", func(tx *gorm.DB) {
				if mode == "claim-read" && tx.Statement.Table == "auth_oauth_states" || (mode == "identity-read" || mode == "identity-list") && tx.Statement.Table == "auth_identities" {
					tx.AddError(target)
				}
				if mode == "identity-count" && tx.Statement.Table == "auth_identities" {
					if _, ok := tx.Statement.Dest.(*int64); ok {
						tx.AddError(target)
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
			defer db.Callback().Query().Remove("test:oauth_query_failure")
			if err := db.Callback().Update().Before("gorm:update").Register("test:oauth_update_failure", func(tx *gorm.DB) {
				if mode == "claim-update" && tx.Statement.Table == "auth_oauth_states" || mode == "account-lock" && tx.Statement.Table == "users" || mode == "identity-refresh" && tx.Statement.Table == "auth_identities" {
					tx.AddError(target)
				}
			}); err != nil {
				t.Fatal(err)
			}
			defer db.Callback().Update().Remove("test:oauth_update_failure")
			if err := db.Callback().Update().After("gorm:update").Register("test:oauth_zero_refresh", func(tx *gorm.DB) {
				if mode == "zero-refresh" && tx.Statement.Table == "auth_identities" {
					tx.RowsAffected = 0
				}
			}); err != nil {
				t.Fatal(err)
			}
			defer db.Callback().Update().Remove("test:oauth_zero_refresh")
			if err := db.Callback().Delete().Before("gorm:delete").Register("test:oauth_delete_failure", func(tx *gorm.DB) {
				if mode == "identity-delete" && tx.Statement.Table == "auth_identities" {
					tx.AddError(target)
				}
			}); err != nil {
				t.Fatal(err)
			}
			defer db.Callback().Delete().Remove("test:oauth_delete_failure")
			if err := db.Callback().Delete().After("gorm:delete").Register("test:oauth_zero_delete", func(tx *gorm.DB) {
				if mode == "zero-delete" && tx.Statement.Table == "auth_identities" {
					tx.RowsAffected = 0
				}
			}); err != nil {
				t.Fatal(err)
			}
			defer db.Callback().Delete().Remove("test:oauth_zero_delete")
			var err error
			switch mode {
			case "state-create":
				_, err = flows.Begin(nil, provider, authgorm.OAuthStartInput{})
			case "identity-list":
				_, err = flows.Identities(nil, principal)
			case "identity-delete", "identity-count", "zero-delete":
				err = flows.Unlink(nil, principal, "offline", "subject")
			default:
				_, err = flows.Complete(nil, provider, completeOAuthInput(start))
			}
			expected := target
			if mode == "zero-insert" {
				expected = authgorm.ErrOAuthAlreadyLinked
			}
			if mode == "zero-delete" {
				expected = authgorm.ErrOAuthIdentityNotFound
			}
			if mode == "zero-refresh" {
				if err != nil {
					t.Fatalf("unchanged-row ownership check: %v", err)
				}
				return
			}
			if !errors.Is(err, expected) {
				t.Fatalf("storage failure classification: %v", err)
			}
		})
	}
}

// TestOAuthTrustedSurfacePreservesPrivilegedServerComposition keeps browser-proof bypass explicit and named.
func TestOAuthTrustedSurfacePreservesPrivilegedServerComposition(t *testing.T) {
	db, flows, provider := newOAuthFixture(t)
	result, err := flows.Trusted().Provision(nil, provider.identity)
	if err != nil || !result.Created || result.Login.Refresh.Encode() != "" || oauthCount(t, db, "auth_sessions") != 0 {
		t.Fatalf("trusted provisioning: %v", err)
	}
	again, err := flows.Trusted().Provision(nil, provider.identity)
	if err != nil || again.Created || again.AccountID != result.AccountID {
		t.Fatalf("trusted existing subject: %v", err)
	}
	rows, err := flows.Trusted().AccountIdentities(nil, result.AccountID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("trusted metadata: %v", err)
	}
	login, err := flows.Trusted().Authenticate(nil, provider, oauth.Callback{}, "browser", "127.0.0.1")
	if err != nil || login.AccountID != result.AccountID || login.Login.Refresh.Encode() == "" || oauthCount(t, db, "auth_sessions") != 1 {
		t.Fatalf("trusted provider session: %v", err)
	}
	local := seedOAuthLocal(t, db, 10, "local@example.com", true)
	if _, err := flows.Trusted().LinkAccount(nil, local.AccountID, provider.identity); !errors.Is(err, authgorm.ErrOAuthAlreadyLinked) {
		t.Fatalf("trusted subject ownership: %v", err)
	}
	provider.identity.Subject = "local-link"
	linked, err := flows.Trusted().LinkAccount(nil, local.AccountID, provider.identity)
	if err != nil || linked.UserID != local.AccountID {
		t.Fatalf("trusted account link: %v", err)
	}
	if err := flows.Trusted().UnlinkAccount(nil, local.AccountID, "offline", "local-link"); err != nil {
		t.Fatal(err)
	}
	if err := flows.Trusted().UnlinkAccount(nil, result.AccountID, "offline", "subject"); !errors.Is(err, authgorm.ErrOAuthLastAuthMethod) {
		t.Fatalf("trusted last method protection: %v", err)
	}
	if _, err := flows.Trusted().Provision(nil, oauth.Identity{}); !errors.Is(err, oauth.ErrInvalidIdentity) {
		t.Fatal("trusted surface accepted missing identity proof")
	}
	provider.disabled = true
	if _, err := flows.Trusted().Authenticate(nil, provider, oauth.Callback{}, "", ""); !errors.Is(err, oauth.ErrDisabled) {
		t.Fatal("trusted surface enabled disabled provider")
	}
}

// TestOAuthBrowserSessionsCommitMetadataAtomically selects browser continuity without changing the default schema contract.
func TestOAuthBrowserSessionsCommitMetadataAtomically(t *testing.T) {
	for _, failMetadata := range []bool{false, true} {
		t.Run(fmt.Sprintf("fail=%v", failMetadata), func(t *testing.T) {
			db, legacy, provider := newOAuthFixture(t)
			raw, err := os.ReadFile("migrations/000004_browser_sessions.sqlite.sql")
			if err != nil {
				t.Fatal(err)
			}
			for _, statement := range strings.Split(string(raw), ";") {
				if strings.TrimSpace(statement) != "" {
					if err := db.Exec(statement).Error; err != nil {
						t.Fatal(err)
					}
				}
			}
			flows := legacy.WithBrowserSessions(time.Hour)
			start := startOAuth(t, flows, provider, nil)
			target := errors.New("browser metadata write unavailable")
			if failMetadata {
				if err := db.Callback().Update().Before("gorm:update").Register("test:oauth_browser_failure", func(tx *gorm.DB) {
					if tx.Statement.Table == "auth_sessions" {
						tx.AddError(target)
					}
				}); err != nil {
					t.Fatal(err)
				}
				defer db.Callback().Update().Remove("test:oauth_browser_failure")
			}
			result, err := flows.Complete(nil, provider, completeOAuthInput(start))
			if failMetadata {
				if !errors.Is(err, target) {
					t.Fatalf("browser write failure: %v", err)
				}
				for _, table := range []string{"users", "auth_identities", "auth_sessions"} {
					if oauthCount(t, db, table) != 0 {
						t.Fatalf("failed browser metadata left %s writes", table)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var row struct {
				BrowserRefreshExpiresAt *time.Time
				BrowserRefreshTokenHash string
			}
			if err := db.Table("auth_sessions").Where("id = ?", result.Login.Refresh.SessionID()).Take(&row).Error; err != nil {
				t.Fatal(err)
			}
			if row.BrowserRefreshExpiresAt == nil || row.BrowserRefreshTokenHash != result.Login.Refresh.Digest() {
				t.Fatal("OAuth session omitted committed browser lifetime proof")
			}
		})
	}
}

//go:build integration

package authapp

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/bcrypt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"goforj.dev/cache"
	"goforj.dev/env/v3"
	"goforj.dev/orm"
	"goforj.dev/web"
	"goforj.dev/web/webtest"
	_ "modernc.org/sqlite"
)

// schema contains the stock tables after the additive migrations.
//
//go:embed testdata/schema.sql
var schema string

// silentLogger keeps test diagnostics isolated.
type silentLogger struct{}

// GetWriter discards delivery events in service tests.
func (silentLogger) GetWriter() zerolog.Logger { return zerolog.Nop() }

// TestEnsureBootstrapUserCreatesLocalAdminIntegration checks ensure bootstrap user creates local admin.
func TestEnsureBootstrapUserCreatesLocalAdminIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)

	t.Setenv("AUTH_BOOTSTRAP_USERNAME", "admin")
	t.Setenv("AUTH_BOOTSTRAP_PASSWORD", "admin")
	t.Setenv("AUTH_BOOTSTRAP_EMAIL", "admin@example.com")
	created, err := h.service.EnsureBootstrapUserFromEnv()
	if err != nil {
		t.Fatalf("ensure bootstrap user: %v", err)
	}
	if !created {
		t.Fatal("expected bootstrap user to be created")
	}

	user, err := h.usersByLogin(context.Background(), "admin")
	if err != nil {
		t.Fatalf("find bootstrap user: %v", err)
	}
	if user.Email != "admin@example.com" {
		t.Fatalf("bootstrap user email = %q, want %q", user.Email, "admin@example.com")
	}
	if !user.Active {
		t.Fatal("expected bootstrap user to be active")
	}
	if user.DisplayName != "Administrator" {
		t.Fatalf("bootstrap user display_name = %q, want %q", user.DisplayName, "Administrator")
	}
	if user.AvatarURL != "" {
		t.Fatalf("bootstrap user avatar_url = %q, want empty", user.AvatarURL)
	}
	if user.Timezone != "" {
		t.Fatalf("bootstrap user timezone = %q, want empty", user.Timezone)
	}
	if user.Locale != "" {
		t.Fatalf("bootstrap user locale = %q, want empty", user.Locale)
	}
	if user.LastLoginAt != nil {
		t.Fatalf("bootstrap user last_login_at = %v, want nil", user.LastLoginAt)
	}
	if user.LastSeenAt != nil {
		t.Fatalf("bootstrap user last_seen_at = %v, want nil", user.LastSeenAt)
	}

	createdAgain, err := h.service.EnsureBootstrapUserFromEnv()
	if err != nil {
		t.Fatalf("ensure bootstrap user again: %v", err)
	}
	if createdAgain {
		t.Fatal("expected second bootstrap run to no-op")
	}
}

// TestEnsureBootstrapUserNoOpsBeforeMigrationsIntegration checks ensure bootstrap user no ops before migrations.
func TestEnsureBootstrapUserNoOpsBeforeMigrationsIntegration(t *testing.T) {
	t.Setenv("APP_ENV", "local")
	t.Setenv("AUTH_BOOTSTRAP_USERNAME", "admin")
	t.Setenv("AUTH_BOOTSTRAP_PASSWORD", "admin")
	t.Setenv("AUTH_BOOTSTRAP_EMAIL", "admin@example.com")
	service := testService(t, false)
	created, err := service.EnsureBootstrapUserFromEnv()
	if err != nil {
		t.Fatalf("ensure bootstrap user without migrations: %v", err)
	}
	if created {
		t.Fatal("expected bootstrap user creation to no-op before migrations")
	}
}

// TestEnsureBootstrapUserNoOpsOutsideLocalIntegration checks ensure bootstrap user no ops outside local.
func TestEnsureBootstrapUserNoOpsOutsideLocalIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	t.Setenv("APP_ENV", "production")
	t.Setenv("AUTH_BOOTSTRAP_USERNAME", "admin")
	t.Setenv("AUTH_BOOTSTRAP_PASSWORD", "admin")
	t.Setenv("AUTH_BOOTSTRAP_EMAIL", "admin@example.com")
	created, err := h.service.EnsureBootstrapUserFromEnv()
	if err != nil {
		t.Fatalf("ensure bootstrap user outside local: %v", err)
	}
	if created {
		t.Fatal("expected bootstrap user creation to no-op outside local env")
	}
	if _, err := h.usersByLogin(context.Background(), "admin"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("outside-local bootstrap user lookup error = %v, want %v", err, sql.ErrNoRows)
	}
}

// TestEnsureLocalBootstrapUserFromEnvIntegration checks ensure local bootstrap user from env.
func TestEnsureLocalBootstrapUserFromEnvIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	t.Setenv("AUTH_BOOTSTRAP_USERNAME", "admin")
	t.Setenv("AUTH_BOOTSTRAP_PASSWORD", "admin")
	t.Setenv("AUTH_BOOTSTRAP_EMAIL", "admin@example.com")

	created, err := h.service.EnsureLocalBootstrapUserFromEnv()
	if err != nil {
		t.Fatalf("ensure local bootstrap user: %v", err)
	}
	if !created {
		t.Fatal("expected local bootstrap user to be created")
	}

	t.Setenv("APP_ENV", "production")
	if _, err := h.service.EnsureLocalBootstrapUserFromEnv(); err == nil {
		t.Fatal("expected local bootstrap wrapper to fail outside local env")
	}
}

// TestCreateUserIntegration checks create user.
func TestCreateUserIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)

	user, err := h.service.CreateUser(context.Background(), "alice", "alice@example.com", "Secret-pass", "", true)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if user.Username != "alice" {
		t.Fatalf("created username = %q, want %q", user.Username, "alice")
	}
	if user.DisplayName != "alice" {
		t.Fatalf("created display_name = %q, want %q", user.DisplayName, "alice")
	}
	if !user.Active {
		t.Fatal("expected created user to be active")
	}
	if user.PasswordHash == "" {
		t.Fatal("expected created user password hash")
	}

	reloadedUser, err := h.usersByLogin(context.Background(), "alice")
	if err != nil {
		t.Fatalf("reload created user: %v", err)
	}
	if reloadedUser.Email != "alice@example.com" {
		t.Fatalf("created email = %q, want %q", reloadedUser.Email, "alice@example.com")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(reloadedUser.PasswordHash), []byte("Secret-pass")); err != nil {
		t.Fatalf("created password hash mismatch: %v", err)
	}

	if _, err := h.service.CreateUser(context.Background(), "alice", "alice2@example.com", "Secret-pass", "", true); err == nil {
		t.Fatal("expected duplicate user create to fail")
	}
}

// TestCreateUserEnforcesConfiguredPasswordPolicyIntegration checks create user enforces configured password policy.
func TestCreateUserEnforcesConfiguredPasswordPolicyIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	t.Setenv("AUTH_PASSWORD_REQUIRE_NUMBER", "true")

	if _, err := h.service.CreateUser(context.Background(), "alice", "alice@example.com", "Secret-pass", "", true); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("create user weak password error = %v, want %v", err, ErrWeakPassword)
	}
	if _, err := h.service.CreateUser(context.Background(), "alice", "alice@example.com", "Secret-pass1", "", true); err != nil {
		t.Fatalf("create user with number: %v", err)
	}
}

// TestCreateUserPersistencertsCombinedPasswordRequirementsIntegration checks create user persistencerts combined password requirements.
func TestCreateUserPersistencertsCombinedPasswordRequirementsIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	t.Setenv("AUTH_PASSWORD_MIN_LENGTH", "10")
	t.Setenv("AUTH_PASSWORD_REQUIRE_UPPER", "true")
	t.Setenv("AUTH_PASSWORD_REQUIRE_NUMBER", "true")
	t.Setenv("AUTH_PASSWORD_REQUIRE_SYMBOL", "false")

	_, err := h.service.CreateUser(context.Background(), "alice", "alice@example.com", "short", "", true)
	if !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("create user combined password policy error = %v, want %v", err, ErrWeakPassword)
	}
	if err == nil || err.Error() != "password must be at least 10 characters, include an uppercase letter, include a number" {
		t.Fatalf("combined password policy error = %v", err)
	}
}

// TestSetPasswordIntegration checks set password.
func TestSetPasswordIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})
	lockUntil := time.Now().UTC().Add(time.Hour)
	user.FailedLoginAttempts = 3
	user.LockedUntil = &lockUntil
	if err := h.usersSave(context.Background(), user); err != nil {
		t.Fatalf("seed locked user: %v", err)
	}

	updatedUser, err := h.service.SetPassword(context.Background(), "alice", "Better-secret")
	if err != nil {
		t.Fatalf("set password: %v", err)
	}
	if updatedUser.FailedLoginAttempts != 0 {
		t.Fatalf("updated failed_login_attempts = %d, want 0", updatedUser.FailedLoginAttempts)
	}
	if updatedUser.LockedUntil != nil {
		t.Fatalf("updated locked_until = %v, want nil", updatedUser.LockedUntil)
	}

	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "alice", Password: "Secret-pass", UserAgent: "ua-old", IPAddress: "127.0.0.1"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("authenticate old password error = %v, want %v", err, ErrInvalidCredentials)
	}
	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "alice", Password: "Better-secret", UserAgent: "ua-new", IPAddress: "127.0.0.1"}); err != nil {
		t.Fatalf("authenticate new password: %v", err)
	}
}

// TestFindOrCreateUserFromProviderIdentityCreatesProviderUserIntegration checks find or create user from provider identity creates provider user.
func TestFindOrCreateUserFromProviderIdentityCreatesProviderUserIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)

	user, identity, created, err := h.service.FindOrCreateUserFromProviderIdentity(context.Background(), ProviderIdentity{
		Provider:      "google",
		Subject:       "google-subject-1",
		Email:         "alice@example.com",
		EmailVerified: true,
		Username:      "alice",
		DisplayName:   "Alice Example",
		AvatarURL:     "https://example.com/alice.png",
	})
	if err != nil {
		t.Fatalf("find or create user from provider identity: %v", err)
	}
	if !created {
		t.Fatal("expected provider identity to create a new user")
	}
	if user.PasswordHash != invalidPasswordHash {
		t.Fatal("expected provider-created user to have an unusable local password hash")
	}
	if user.EmailVerifiedAt == nil {
		t.Fatal("expected provider-created verified email to set email_verified_at")
	}
	if identity.UserID != user.ID {
		t.Fatalf("identity user_id = %d, want %d", identity.UserID, user.ID)
	}
	if identity.Provider != "google" || identity.ProviderSubject != "google-subject-1" {
		t.Fatalf("identity linkage = %s/%s, want google/google-subject-1", identity.Provider, identity.ProviderSubject)
	}
	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "alice@example.com", Password: "Secret-pass", UserAgent: "ua", IPAddress: "127.0.0.1"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("provider-only local password authenticate error = %v, want %v", err, ErrInvalidCredentials)
	}
	identities, err := h.service.Identities(user.ID)
	if err != nil {
		t.Fatalf("list identities: %v", err)
	}
	if len(identities) != 1 {
		t.Fatalf("identities length = %d, want %d", len(identities), 1)
	}
}

// TestFindOrCreateUserFromProviderIdentityRequiresExplicitLinkIntegration checks find or create user from provider identity requires explicit link.
func TestFindOrCreateUserFromProviderIdentityRequiresExplicitLinkIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	matchedUser, identity, created, err := h.service.FindOrCreateUserFromProviderIdentity(context.Background(), ProviderIdentity{
		Provider:      "google",
		Subject:       "google-subject-2",
		Email:         "alice@example.com",
		EmailVerified: true,
	})
	if !errors.Is(err, ErrIdentityLinkRequired) {
		t.Fatalf("find or create same-email provider identity error = %v, want %v", err, ErrIdentityLinkRequired)
	}
	if matchedUser == nil || matchedUser.ID != user.ID {
		t.Fatalf("matched user = %#v, want existing user %d", matchedUser, user.ID)
	}
	if identity != nil {
		t.Fatalf("identity = %#v, want nil", identity)
	}
	if created {
		t.Fatal("expected no user creation when link is required")
	}
}

// TestFindOrCreateUserFromProviderIdentityReusesExistingIdentityIntegration checks find or create user from provider identity reuses existing identity.
func TestFindOrCreateUserFromProviderIdentityReusesExistingIdentityIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)

	user, identity, created, err := h.service.FindOrCreateUserFromProviderIdentity(context.Background(), ProviderIdentity{
		Provider:    "google",
		Subject:     "google-subject-reuse",
		Username:    "alice",
		DisplayName: "Alice One",
	})
	if err != nil {
		t.Fatalf("create provider identity user: %v", err)
	}
	if !created {
		t.Fatal("expected first provider identity to create a user")
	}

	reusedUser, reusedIdentity, reusedCreated, err := h.service.FindOrCreateUserFromProviderIdentity(context.Background(), ProviderIdentity{
		Provider:    "google",
		Subject:     "google-subject-reuse",
		Username:    "alice-updated",
		DisplayName: "Alice Two",
		AvatarURL:   "https://example.com/alice-two.png",
	})
	if err != nil {
		t.Fatalf("reuse provider identity: %v", err)
	}
	if reusedCreated {
		t.Fatal("expected existing provider identity to be reused")
	}
	if reusedUser.ID != user.ID {
		t.Fatalf("reused user id = %d, want %d", reusedUser.ID, user.ID)
	}
	if reusedIdentity.ID != identity.ID {
		t.Fatalf("reused identity id = %d, want %d", reusedIdentity.ID, identity.ID)
	}
	reloadedIdentity, err := h.identitiesByProviderSubject(context.Background(), "google", "google-subject-reuse")
	if err != nil {
		t.Fatalf("reload reused identity: %v", err)
	}
	if reloadedIdentity.ProviderDisplayName != "Alice Two" {
		t.Fatalf("reloaded identity display name = %q, want %q", reloadedIdentity.ProviderDisplayName, "Alice Two")
	}
	if reloadedIdentity.ProviderAvatarURL != "https://example.com/alice-two.png" {
		t.Fatalf("reloaded identity avatar = %q, want %q", reloadedIdentity.ProviderAvatarURL, "https://example.com/alice-two.png")
	}
}

// TestLinkIdentityIntegration checks link identity.
func TestLinkIdentityIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	identity, err := h.service.LinkIdentity(context.Background(), user.ID, ProviderIdentity{
		Provider:      "google",
		Subject:       "google-subject-3",
		Email:         "alice@example.com",
		EmailVerified: true,
		Username:      "alice-google",
		DisplayName:   "Alice Example",
		AvatarURL:     "https://example.com/alice-google.png",
	})
	if err != nil {
		t.Fatalf("link identity: %v", err)
	}
	if identity.UserID != user.ID {
		t.Fatalf("identity user_id = %d, want %d", identity.UserID, user.ID)
	}
	reloadedUser, err := h.usersByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload linked user: %v", err)
	}
	if reloadedUser.EmailVerifiedAt == nil {
		t.Fatal("expected verified provider email to mark the user verified when emails match")
	}
	identities, err := h.service.Identities(user.ID)
	if err != nil {
		t.Fatalf("list linked identities: %v", err)
	}
	if len(identities) != 1 {
		t.Fatalf("identities length = %d, want %d", len(identities), 1)
	}
	if identities[0].ProviderDisplayName != "Alice Example" {
		t.Fatalf("identity display name = %q, want %q", identities[0].ProviderDisplayName, "Alice Example")
	}
}

// TestLinkIdentityRejectsAlreadyLinkedIntegration checks link identity rejects already linked.
func TestLinkIdentityRejectsAlreadyLinkedIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	firstUser := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})
	secondUser := h.createUser(t, authIntegrationUserInput{
		Username: "bob",
		Email:    "bob@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	if _, err := h.service.LinkIdentity(context.Background(), firstUser.ID, ProviderIdentity{
		Provider: "google",
		Subject:  "google-subject-4",
	}); err != nil {
		t.Fatalf("seed first identity link: %v", err)
	}
	if _, err := h.service.LinkIdentity(context.Background(), secondUser.ID, ProviderIdentity{
		Provider: "google",
		Subject:  "google-subject-4",
	}); !errors.Is(err, ErrIdentityAlreadyLinked) {
		t.Fatalf("link already-linked identity error = %v, want %v", err, ErrIdentityAlreadyLinked)
	}
}

// TestUnlinkIdentityProtectsLastAuthMethodIntegration checks unlink identity protects last auth method.
func TestUnlinkIdentityProtectsLastAuthMethodIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user, _, _, err := h.service.FindOrCreateUserFromProviderIdentity(context.Background(), ProviderIdentity{
		Provider: "google",
		Subject:  "google-subject-5",
	})
	if err != nil {
		t.Fatalf("create provider-only user: %v", err)
	}

	if err := h.service.UnlinkIdentity(context.Background(), user.ID, "google", "google-subject-5"); !errors.Is(err, ErrLastAuthMethod) {
		t.Fatalf("unlink last auth method error = %v, want %v", err, ErrLastAuthMethod)
	}
	if _, err := h.service.SetPassword(context.Background(), user.Username, "Now-has-password"); err != nil {
		t.Fatalf("set password for provider user: %v", err)
	}
	if err := h.service.UnlinkIdentity(context.Background(), user.ID, "google", "google-subject-5"); err != nil {
		t.Fatalf("unlink identity after local password: %v", err)
	}
	if _, err := h.identitiesByProviderSubject(context.Background(), "google", "google-subject-5"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("identity lookup after unlink error = %v, want %v", err, sql.ErrNoRows)
	}
}

// TestAuthenticateWithProviderIntegration checks authenticate with provider.
func TestAuthenticateWithProviderIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	provider := fakeOAuthProvider{
		name: "google",
		identity: ProviderIdentity{
			Subject:       "google-subject-6",
			Email:         "alice@example.com",
			EmailVerified: true,
			Username:      "alice",
			DisplayName:   "Alice Example",
		},
	}

	user, identity, tokens, err := h.service.AuthenticateWithProvider(context.Background(), provider, OAuthCallback{
		Code:        "oauth-code",
		State:       "oauth-state",
		RedirectURI: "http://localhost/callback",
	}, "Mozilla/5.0", "127.0.0.1")
	if err != nil {
		t.Fatalf("authenticate with provider: %v", err)
	}
	if user.LastLoginAt == nil || user.LastSeenAt == nil {
		t.Fatal("expected provider auth to record user login activity")
	}
	if identity == nil || identity.LastLoginAt == nil {
		t.Fatalf("identity last_login_at = %#v, want non-nil", identity)
	}
	if tokens.SessionID == "" || tokens.RefreshToken == "" || tokens.AccessToken == "" {
		t.Fatalf("provider tokens = %#v, want populated session tokens", tokens)
	}
	session, err := h.sessionsByID(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("load provider session: %v", err)
	}
	if session.UserID != user.ID {
		t.Fatalf("provider session user_id = %d, want %d", session.UserID, user.ID)
	}

	localUser := h.createUser(t, authIntegrationUserInput{
		Username: "bob",
		Email:    "bob@example.com",
		Password: "Secret-pass",
		Active:   true,
	})
	blockedProvider := fakeOAuthProvider{
		name: "github",
		identity: ProviderIdentity{
			Subject:       "github-subject-1",
			Email:         "bob@example.com",
			EmailVerified: true,
			Username:      "bob-gh",
		},
	}
	if _, _, _, err := h.service.AuthenticateWithProvider(context.Background(), blockedProvider, OAuthCallback{}, "ua", "127.0.0.1"); !errors.Is(err, ErrIdentityLinkRequired) {
		t.Fatalf("provider auth same-email auto-link error = %v, want %v", err, ErrIdentityLinkRequired)
	}
	if _, err := h.service.LinkIdentity(context.Background(), localUser.ID, ProviderIdentity{
		Provider:      "github",
		Subject:       "github-subject-1",
		Email:         "bob@example.com",
		EmailVerified: true,
		Username:      "bob-gh",
	}); err != nil {
		t.Fatalf("link provider for existing user: %v", err)
	}
	linkedUser, linkedIdentity, linkedTokens, err := h.service.AuthenticateWithProvider(context.Background(), blockedProvider, OAuthCallback{}, "ua", "127.0.0.1")
	if err != nil {
		t.Fatalf("authenticate linked provider: %v", err)
	}
	if linkedUser.ID != localUser.ID {
		t.Fatalf("linked provider user id = %d, want %d", linkedUser.ID, localUser.ID)
	}
	if linkedIdentity == nil || linkedIdentity.UserID != localUser.ID {
		t.Fatalf("linked provider identity = %#v, want user %d", linkedIdentity, localUser.ID)
	}
	if linkedTokens.SessionID == "" {
		t.Fatal("expected linked provider auth to issue a session")
	}
}

// TestAuthenticateByUsernameAndEmailIntegration checks authenticate by username and email.
func TestAuthenticateByUsernameAndEmailIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username:        "alice",
		Email:           "alice@example.com",
		DisplayName:     "Alice Example",
		AvatarURL:       "https://cdn.example.com/alice.png",
		Password:        "Secret-pass",
		Active:          true,
		Timezone:        "America/New_York",
		Locale:          "en-US",
		EmailVerifiedAt: ptrTime(time.Date(2026, 4, 8, 12, 0, 0, 0, time.UTC)),
	})

	authenticated, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "alice", Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate by username: %v", err)
	}
	if authenticated.ID != user.ID {
		t.Fatalf("authenticated user id = %d, want %d", authenticated.ID, user.ID)
	}
	if authenticated.DisplayName != "Alice Example" {
		t.Fatalf("authenticated display_name = %q, want %q", authenticated.DisplayName, "Alice Example")
	}
	if authenticated.AvatarURL != "https://cdn.example.com/alice.png" {
		t.Fatalf("authenticated avatar_url = %q, want %q", authenticated.AvatarURL, "https://cdn.example.com/alice.png")
	}
	if authenticated.Timezone != "America/New_York" {
		t.Fatalf("authenticated timezone = %q, want %q", authenticated.Timezone, "America/New_York")
	}
	if authenticated.Locale != "en-US" {
		t.Fatalf("authenticated locale = %q, want %q", authenticated.Locale, "en-US")
	}
	if authenticated.EmailVerifiedAt == nil {
		t.Fatal("expected authenticated email_verified_at to be set")
	}
	if authenticated.LastLoginAt == nil {
		t.Fatal("expected authenticated last_login_at to be set")
	}
	if authenticated.LastSeenAt == nil {
		t.Fatal("expected authenticated last_seen_at to be set")
	}
	if tokens.AccessToken == "" || tokens.RefreshToken == "" || tokens.SessionID == "" {
		t.Fatalf("expected non-empty session tokens, got %#v", tokens)
	}

	session, err := h.sessionsByID(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("load created session: %v", err)
	}
	if session.UserAgent != "ua-one" {
		t.Fatalf("session user agent = %q, want %q", session.UserAgent, "ua-one")
	}
	if session.IPAddress != "127.0.0.1" {
		t.Fatalf("session ip = %q, want %q", session.IPAddress, "127.0.0.1")
	}

	reloadedUser, err := h.usersByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload user after login: %v", err)
	}
	if reloadedUser.LastLoginAt == nil {
		t.Fatal("expected persisted user last_login_at after login")
	}
	if reloadedUser.LastSeenAt == nil {
		t.Fatal("expected persisted user last_seen_at after login")
	}

	byEmail, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "alice@example.com", Password: "Secret-pass", UserAgent: "ua-two", IPAddress: "127.0.0.2"})
	if err != nil {
		t.Fatalf("authenticate by email: %v", err)
	}
	if byEmail.ID != user.ID {
		t.Fatalf("email-authenticated user id = %d, want %d", byEmail.ID, user.ID)
	}
}

// TestAuthenticateFailsClosedWithoutJWTSecretIntegration checks authenticate fails closed without jwtsecret.
func TestAuthenticateFailsClosedWithoutJWTSecretIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	t.Setenv("API_JWT_SECRET_KEY", "")
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "alice", Password: "Secret-pass", UserAgent: "ua", IPAddress: "127.0.0.1"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("authenticate without jwt secret error = %v, want %v", err, ErrInvalidConfig)
	}
}

// TestAuthenticateRejectsInvalidOrInactiveUsersIntegration checks authenticate rejects invalid or inactive users.
func TestAuthenticateRejectsInvalidOrInactiveUsersIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})
	h.createUser(t, authIntegrationUserInput{
		Username: "disabled",
		Email:    "disabled@example.com",
		Password: "Secret-pass",
		Active:   false,
	})

	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "alice", Password: "wrong-pass", UserAgent: "ua", IPAddress: "127.0.0.1"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("authenticate wrong password error = %v, want %v", err, ErrInvalidCredentials)
	}
	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "disabled", Password: "Secret-pass", UserAgent: "ua", IPAddress: "127.0.0.1"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("authenticate inactive user error = %v, want %v", err, ErrInvalidCredentials)
	}
	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "missing", Password: "Secret-pass", UserAgent: "ua", IPAddress: "127.0.0.1"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("authenticate missing user error = %v, want %v", err, ErrInvalidCredentials)
	}
}

// TestAuthenticateRateLimitsAndLocksAccountIntegration checks authenticate rate limits and locks account.
func TestAuthenticateRateLimitsAndLocksAccountIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	t.Setenv("AUTH_LOGIN_LOCKOUT_ATTEMPTS", "2")
	t.Setenv("AUTH_LOGIN_LOCKOUT_DURATION", "1h")
	t.Setenv("AUTH_LOGIN_RATE_LIMIT_ATTEMPTS", "3")
	t.Setenv("AUTH_LOGIN_RATE_LIMIT_DURATION", "1h")
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "wrong-pass", UserAgent: "ua", IPAddress: "127.0.0.1"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("first wrong password error = %v, want %v", err, ErrInvalidCredentials)
	}
	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "wrong-pass", UserAgent: "ua", IPAddress: "127.0.0.1"}); !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("second wrong password error = %v, want %v", err, ErrAccountLocked)
	}
	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua", IPAddress: "127.0.0.1"}); !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("locked account authenticate error = %v, want %v", err, ErrAccountLocked)
	}

	reloadedUser, err := h.usersByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload locked user: %v", err)
	}
	if reloadedUser.LockedUntil == nil {
		t.Fatal("expected locked_until to be populated")
	}

	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "missing", Password: "Secret-pass", UserAgent: "ua", IPAddress: "127.0.0.2"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("first missing user error = %v, want %v", err, ErrInvalidCredentials)
	}
	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "missing", Password: "Secret-pass", UserAgent: "ua", IPAddress: "127.0.0.2"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("second missing user error = %v, want %v", err, ErrInvalidCredentials)
	}
	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "missing", Password: "Secret-pass", UserAgent: "ua", IPAddress: "127.0.0.2"}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("third missing user error = %v, want %v", err, ErrRateLimited)
	}
}

// TestAuthenticateClearsFailedStateAfterSuccessfulLoginIntegration checks authenticate clears failed state after successful login.
func TestAuthenticateClearsFailedStateAfterSuccessfulLoginIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	t.Setenv("AUTH_LOGIN_LOCKOUT_ATTEMPTS", "5")
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "wrong-pass", UserAgent: "ua", IPAddress: "127.0.0.1"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password error = %v, want %v", err, ErrInvalidCredentials)
	}
	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua", IPAddress: "127.0.0.1"}); err != nil {
		t.Fatalf("authenticate after one failure: %v", err)
	}

	reloadedUser, err := h.usersByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload user after successful login: %v", err)
	}
	if reloadedUser.FailedLoginAttempts != 0 {
		t.Fatalf("failed_login_attempts = %d, want 0", reloadedUser.FailedLoginAttempts)
	}
	if reloadedUser.LockedUntil != nil {
		t.Fatalf("locked_until = %v, want nil", reloadedUser.LockedUntil)
	}
	if _, err := h.attemptsByScopeIdentifierIP(context.Background(), "login", user.Username, "127.0.0.1"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("login attempt lookup error = %v, want %v", err, sql.ErrNoRows)
	}
}

// TestAuthenticateLockoutExpiresIntegration checks authenticate lockout expires.
func TestAuthenticateLockoutExpiresIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	t.Setenv("AUTH_LOGIN_LOCKOUT_ATTEMPTS", "2")
	t.Setenv("AUTH_LOGIN_LOCKOUT_DURATION", "1s")
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "wrong-pass", UserAgent: "ua", IPAddress: "127.0.0.1"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("first wrong password error = %v, want %v", err, ErrInvalidCredentials)
	}
	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "wrong-pass", UserAgent: "ua", IPAddress: "127.0.0.1"}); !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("second wrong password error = %v, want %v", err, ErrAccountLocked)
	}

	time.Sleep(2500 * time.Millisecond)

	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua", IPAddress: "127.0.0.1"}); err != nil {
		t.Fatalf("authenticate after lockout expiry: %v", err)
	}
}

// TestAuthenticateRateLimitExpiresAndScopesPerIPIntegration checks authenticate rate limit expires and scopes per ipintegration.
func TestAuthenticateRateLimitExpiresAndScopesPerIPIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	t.Setenv("AUTH_LOGIN_RATE_LIMIT_ATTEMPTS", "2")
	t.Setenv("AUTH_LOGIN_RATE_LIMIT_DURATION", "1s")
	if err := env.Load(); err != nil {
		t.Fatalf("reload env: %v", err)
	}

	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "missing", Password: "Secret-pass", UserAgent: "ua", IPAddress: "127.0.0.2"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("first missing user error = %v, want %v", err, ErrInvalidCredentials)
	}
	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "missing", Password: "Secret-pass", UserAgent: "ua", IPAddress: "127.0.0.2"}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("second missing user error = %v, want %v", err, ErrRateLimited)
	}
	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "missing", Password: "Secret-pass", UserAgent: "ua", IPAddress: "127.0.0.3"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("different ip missing user error = %v, want %v", err, ErrInvalidCredentials)
	}

	time.Sleep(2500 * time.Millisecond)

	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "missing", Password: "Secret-pass", UserAgent: "ua", IPAddress: "127.0.0.2"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("missing user after rate limit expiry error = %v, want %v", err, ErrInvalidCredentials)
	}
}

// TestControllerLoginMeLogoutIntegration checks controller login me logout.
func TestControllerLoginMeLogoutIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	loginRec := h.doJSON(
		http.MethodPost,
		"/auth/login",
		map[string]any{"login": "alice", "password": "Secret-pass"},
		h.controller.Login,
		nil,
		nil,
	)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status = %d, want %d\nbody:\n%s", loginRec.Code, http.StatusOK, loginRec.Body.String())
	}
	if h.cookie(loginRec, AccessCookieName) == nil || h.cookie(loginRec, RefreshCookieName) == nil {
		t.Fatalf("expected auth cookies after login, got %#v", loginRec.Result().Cookies())
	}

	meHandler := h.service.RequireAuth(h.controller.Me)
	meRec := h.doJSON(http.MethodGet, "/auth/me", nil, meHandler, nil, loginRec.Result().Cookies())
	if meRec.Code != http.StatusOK {
		t.Fatalf("me status = %d, want %d\nbody:\n%s", meRec.Code, http.StatusOK, meRec.Body.String())
	}
	meBody := h.decodeJSON(meRec)
	if userMap, ok := meBody["user"].(map[string]any); !ok {
		t.Fatalf("expected user payload in me response, got %#v", meBody)
	} else if got := userMap["username"]; got != user.Username {
		t.Fatalf("me username = %#v, want %q", got, user.Username)
	} else if got := userMap["avatar_url"]; got != user.AvatarURL {
		t.Fatalf("me avatar_url = %#v, want %q", got, user.AvatarURL)
	} else if got := userMap["timezone"]; got != user.Timezone {
		t.Fatalf("me timezone = %#v, want %q", got, user.Timezone)
	} else if got := userMap["locale"]; got != user.Locale {
		t.Fatalf("me locale = %#v, want %q", got, user.Locale)
	} else if got := userMap["active"]; got != user.Active {
		t.Fatalf("me active = %#v, want %v", got, user.Active)
	} else if got := userMap["last_login_at"]; got == nil {
		t.Fatal("expected me last_login_at to be populated")
	} else if got := userMap["last_seen_at"]; got == nil {
		t.Fatal("expected me last_seen_at to be populated")
	}

	logoutRec := h.doJSON(http.MethodPost, "/auth/logout", nil, h.controller.Logout, nil, loginRec.Result().Cookies())
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout status = %d, want %d\nbody:\n%s", logoutRec.Code, http.StatusOK, logoutRec.Body.String())
	}

	logoutCtx, _ := h.newContext(http.MethodPost, "/auth/logout", nil, loginRec.Result().Cookies(), nil)
	sessionID := h.service.sessionIDFromRequest(logoutCtx)
	session, err := h.sessionsByID(context.Background(), sessionID)
	if err != nil {
		t.Fatalf("load revoked session: %v", err)
	}
	if session.RevokedAt == nil {
		t.Fatal("expected session to be revoked after logout")
	}
}

// TestControllerLogoutAllRevokesEverySessionIntegration checks controller logout all revokes every session.
func TestControllerLogoutAllRevokesEverySessionIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, firstTokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate first session: %v", err)
	}
	_, secondTokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-two", IPAddress: "127.0.0.2"})
	if err != nil {
		t.Fatalf("authenticate second session: %v", err)
	}
	if _, err := h.sessionsByID(context.Background(), firstTokens.SessionID); err != nil {
		t.Fatalf("prime first session cache: %v", err)
	}
	if _, err := h.sessionsByID(context.Background(), secondTokens.SessionID); err != nil {
		t.Fatalf("prime second session cache: %v", err)
	}

	logoutAllHandler := h.service.RequireAuth(h.controller.LogoutAll)
	logoutAllRec := h.doJSON(
		http.MethodPost,
		"/auth/logout-all",
		nil,
		logoutAllHandler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: secondTokens.AccessToken},
			{Name: RefreshCookieName, Value: secondTokens.RefreshToken},
		},
	)
	if logoutAllRec.Code != http.StatusOK {
		t.Fatalf("logout-all status = %d, want %d\nbody:\n%s", logoutAllRec.Code, http.StatusOK, logoutAllRec.Body.String())
	}

	firstSession, err := h.sessionsByID(context.Background(), firstTokens.SessionID)
	if err != nil {
		t.Fatalf("load first session: %v", err)
	}
	if firstSession.RevokedAt == nil {
		t.Fatal("expected first session to be revoked by logout-all")
	}

	secondSession, err := h.sessionsByID(context.Background(), secondTokens.SessionID)
	if err != nil {
		t.Fatalf("load second session: %v", err)
	}
	if secondSession.RevokedAt == nil {
		t.Fatal("expected second session to be revoked by logout-all")
	}
}

// TestControllerSessionsListsOnlyCurrentUsersActiveSessionsIntegration checks controller sessions lists only current users active sessions.
func TestControllerSessionsListsOnlyCurrentUsersActiveSessionsIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	alice := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})
	bob := h.createUser(t, authIntegrationUserInput{
		Username: "bob",
		Email:    "bob@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, aliceCurrent, err := h.service.Authenticate(context.Background(), AuthenticateInput{
		Login:     alice.Username,
		Password:  "Secret-pass",
		UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
		IPAddress: "127.0.0.10",
	})
	if err != nil {
		t.Fatalf("authenticate alice current session: %v", err)
	}
	_, aliceOther, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: alice.Username, Password: "Secret-pass", UserAgent: "ua-other", IPAddress: "127.0.0.11"})
	if err != nil {
		t.Fatalf("authenticate alice other session: %v", err)
	}
	_, bobTokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: bob.Username, Password: "Secret-pass", UserAgent: "ua-bob", IPAddress: "127.0.0.12"})
	if err != nil {
		t.Fatalf("authenticate bob session: %v", err)
	}
	if err := h.sessionsRevoke(context.Background(), aliceOther.SessionID, time.Now().UTC()); err != nil {
		t.Fatalf("revoke alice other session: %v", err)
	}

	sessionsHandler := h.service.RequireAuth(h.controller.Sessions)
	rec := h.doJSON(
		http.MethodGet,
		"/auth/sessions",
		nil,
		sessionsHandler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: aliceCurrent.AccessToken},
			{Name: RefreshCookieName, Value: aliceCurrent.RefreshToken},
		},
	)
	if rec.Code != http.StatusOK {
		t.Fatalf("sessions status = %d, want %d\nbody:\n%s", rec.Code, http.StatusOK, rec.Body.String())
	}

	body := h.decodeJSON(rec)
	rawSessions, ok := body["sessions"].([]any)
	if !ok {
		t.Fatalf("expected sessions array, got %#v", body)
	}
	if len(rawSessions) != 1 {
		t.Fatalf("sessions length = %d, want %d", len(rawSessions), 1)
	}

	sessionMap, ok := rawSessions[0].(map[string]any)
	if !ok {
		t.Fatalf("expected session object, got %#v", rawSessions[0])
	}
	if got := sessionMap["id"]; got != aliceCurrent.SessionID {
		t.Fatalf("session id = %#v, want %q", got, aliceCurrent.SessionID)
	}
	if got := sessionMap["current"]; got != true {
		t.Fatalf("session current = %#v, want true", got)
	}
	if got := sessionMap["user_agent"]; got != "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15" {
		t.Fatalf("session user_agent = %#v, want safari ua", got)
	}
	if got := sessionMap["device_label"]; got != "Mac · Safari" {
		t.Fatalf("session device_label = %#v, want %q", got, "Mac · Safari")
	}
	if got := sessionMap["ip_address"]; got != "127.0.0.10" {
		t.Fatalf("session ip_address = %#v, want %q", got, "127.0.0.10")
	}
	if got := sessionMap["created_at"]; got == nil {
		t.Fatal("expected session created_at to be populated")
	}
	if got := sessionMap["expires_at"]; got == nil {
		t.Fatal("expected session expires_at to be populated")
	}

	if _, err := h.sessionsByID(context.Background(), bobTokens.SessionID); err != nil {
		t.Fatalf("expected bob session to remain present: %v", err)
	}
}

// TestControllerPasswordResetRequestAndConfirmIntegration checks controller password reset request and confirm.
func TestControllerPasswordResetRequestAndConfirmIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, existingTokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-current", IPAddress: "127.0.0.40"})
	if err != nil {
		t.Fatalf("authenticate current session: %v", err)
	}
	if _, err := h.sessionsByID(context.Background(), existingTokens.SessionID); err != nil {
		t.Fatalf("prime existing session cache: %v", err)
	}

	requestRec := h.doJSON(
		http.MethodPost,
		"/auth/password-reset/request",
		map[string]any{"login": "alice"},
		h.controller.RequestPasswordReset,
		nil,
		nil,
	)
	if requestRec.Code != http.StatusOK {
		t.Fatalf("password reset request status = %d, want %d\nbody:\n%s", requestRec.Code, http.StatusOK, requestRec.Body.String())
	}
	requestBody := h.decodeJSON(requestRec)
	resetToken, _ := requestBody["reset_token"].(string)
	if resetToken == "" {
		t.Fatalf("expected reset_token in local password reset request, got %#v", requestBody)
	}

	confirmRec := h.doJSON(
		http.MethodPost,
		"/auth/password-reset/confirm",
		map[string]any{"token": resetToken, "new_password": "Better-secret"},
		h.controller.ResetPassword,
		nil,
		nil,
	)
	if confirmRec.Code != http.StatusOK {
		t.Fatalf("password reset confirm status = %d, want %d\nbody:\n%s", confirmRec.Code, http.StatusOK, confirmRec.Body.String())
	}

	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-old", IPAddress: "127.0.0.41"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("authenticate old password after reset error = %v, want %v", err, ErrInvalidCredentials)
	}
	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Better-secret", UserAgent: "ua-new", IPAddress: "127.0.0.42"}); err != nil {
		t.Fatalf("authenticate new password after reset: %v", err)
	}

	existingSession, err := h.sessionsByID(context.Background(), existingTokens.SessionID)
	if err != nil {
		t.Fatalf("load existing session after password reset: %v", err)
	}
	if existingSession.RevokedAt == nil {
		t.Fatal("expected password reset to revoke existing sessions")
	}

	if _, err := h.resetsActiveByTokenHash(context.Background(), hashOpaqueToken(resetToken), time.Now().UTC()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("active reset lookup error = %v, want %v", err, sql.ErrNoRows)
	}
}

// TestControllerPasswordResetRequestDoesNotExposeTokenOutsideLocalByDefaultIntegration checks controller password reset request does not expose token outside local by default.
func TestControllerPasswordResetRequestDoesNotExposeTokenOutsideLocalByDefaultIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	t.Setenv("APP_ENV", "production")
	t.Setenv("AUTH_PASSWORD_RESET_RETURN_TOKEN", "false")
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	requestRec := h.doJSON(
		http.MethodPost,
		"/auth/password-reset/request",
		map[string]any{"login": "alice"},
		h.controller.RequestPasswordReset,
		nil,
		nil,
	)
	if requestRec.Code != http.StatusOK {
		t.Fatalf("password reset request status = %d, want %d\nbody:\n%s", requestRec.Code, http.StatusOK, requestRec.Body.String())
	}
	requestBody := h.decodeJSON(requestRec)
	if _, ok := requestBody["reset_token"]; ok {
		t.Fatalf("expected password reset response not to expose token outside local env, got %#v", requestBody)
	}
}

// TestControllerEmailVerificationRequestAndConfirmIntegration checks controller email verification request and confirm.
func TestControllerEmailVerificationRequestAndConfirmIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-current", IPAddress: "127.0.0.43"})
	if err != nil {
		t.Fatalf("authenticate current session: %v", err)
	}

	requestHandler := h.service.RequireAuth(h.controller.RequestEmailVerification)
	requestRec := h.doJSON(
		http.MethodPost,
		"/auth/email-verification/request",
		nil,
		requestHandler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if requestRec.Code != http.StatusOK {
		t.Fatalf("email verification request status = %d, want %d\nbody:\n%s", requestRec.Code, http.StatusOK, requestRec.Body.String())
	}
	requestBody := h.decodeJSON(requestRec)
	verificationToken, _ := requestBody["verification_token"].(string)
	if verificationToken == "" {
		t.Fatalf("expected verification_token in local email verification request, got %#v", requestBody)
	}

	confirmRec := h.doJSON(
		http.MethodPost,
		"/auth/email-verification/confirm",
		map[string]any{"token": verificationToken},
		h.controller.VerifyEmail,
		nil,
		nil,
	)
	if confirmRec.Code != http.StatusOK {
		t.Fatalf("email verification confirm status = %d, want %d\nbody:\n%s", confirmRec.Code, http.StatusOK, confirmRec.Body.String())
	}
	confirmBody := h.decodeJSON(confirmRec)
	if userMap, ok := confirmBody["user"].(map[string]any); !ok {
		t.Fatalf("expected user payload in email verification confirm response, got %#v", confirmBody)
	} else if got := userMap["email_verified_at"]; got == nil {
		t.Fatal("expected email_verified_at to be populated after verification")
	}

	reloadedUser, err := h.usersByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload verified user: %v", err)
	}
	if reloadedUser.EmailVerifiedAt == nil {
		t.Fatal("expected persisted email_verified_at after verification")
	}
	if _, err := h.verificationsActiveByTokenHash(context.Background(), hashOpaqueToken(verificationToken), time.Now().UTC()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("active verification lookup error = %v, want %v", err, sql.ErrNoRows)
	}
}

// TestControllerEmailVerificationRequestDoesNotExposeTokenOutsideLocalByDefaultIntegration checks controller email verification request does not expose token outside local by default.
func TestControllerEmailVerificationRequestDoesNotExposeTokenOutsideLocalByDefaultIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	t.Setenv("APP_ENV", "production")
	t.Setenv("AUTH_EMAIL_VERIFICATION_RETURN_TOKEN", "false")
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})
	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-current", IPAddress: "127.0.0.46"})
	if err != nil {
		t.Fatalf("authenticate current session: %v", err)
	}

	requestHandler := h.service.RequireAuth(h.controller.RequestEmailVerification)
	requestRec := h.doJSON(
		http.MethodPost,
		"/auth/email-verification/request",
		nil,
		requestHandler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if requestRec.Code != http.StatusOK {
		t.Fatalf("email verification request status = %d, want %d\nbody:\n%s", requestRec.Code, http.StatusOK, requestRec.Body.String())
	}
	requestBody := h.decodeJSON(requestRec)
	if _, ok := requestBody["verification_token"]; ok {
		t.Fatalf("expected email verification response not to expose token outside local env, got %#v", requestBody)
	}
}

// TestControllerEmailVerificationInvalidatesPriorTokenIntegration checks controller email verification invalidates prior token.
func TestControllerEmailVerificationInvalidatesPriorTokenIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})
	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-current", IPAddress: "127.0.0.44"})
	if err != nil {
		t.Fatalf("authenticate current session: %v", err)
	}
	requestHandler := h.service.RequireAuth(h.controller.RequestEmailVerification)
	cookies := []*http.Cookie{
		{Name: AccessCookieName, Value: tokens.AccessToken},
		{Name: RefreshCookieName, Value: tokens.RefreshToken},
	}

	firstRequest := h.doJSON(http.MethodPost, "/auth/email-verification/request", nil, requestHandler, nil, cookies)
	secondRequest := h.doJSON(http.MethodPost, "/auth/email-verification/request", nil, requestHandler, nil, cookies)
	firstToken, _ := h.decodeJSON(firstRequest)["verification_token"].(string)
	secondToken, _ := h.decodeJSON(secondRequest)["verification_token"].(string)
	if firstToken == "" || secondToken == "" {
		t.Fatalf("expected both verification tokens, got first=%q second=%q", firstToken, secondToken)
	}
	if firstToken == secondToken {
		t.Fatal("expected new email verification request to rotate the token")
	}

	staleRec := h.doJSON(
		http.MethodPost,
		"/auth/email-verification/confirm",
		map[string]any{"token": firstToken},
		h.controller.VerifyEmail,
		nil,
		nil,
	)
	if staleRec.Code != http.StatusUnauthorized {
		t.Fatalf("stale verification token status = %d, want %d\nbody:\n%s", staleRec.Code, http.StatusUnauthorized, staleRec.Body.String())
	}

	freshRec := h.doJSON(
		http.MethodPost,
		"/auth/email-verification/confirm",
		map[string]any{"token": secondToken},
		h.controller.VerifyEmail,
		nil,
		nil,
	)
	if freshRec.Code != http.StatusOK {
		t.Fatalf("fresh verification token status = %d, want %d\nbody:\n%s", freshRec.Code, http.StatusOK, freshRec.Body.String())
	}
}

// TestControllerEmailVerificationRejectsExpiredReusedAndInactiveTokensIntegration checks controller email verification rejects expired reused and inactive tokens.
func TestControllerEmailVerificationRejectsExpiredReusedAndInactiveTokensIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	t.Setenv("AUTH_EMAIL_VERIFICATION_TTL", "1s")
	if err := env.Load(); err != nil {
		t.Fatalf("reload env: %v", err)
	}
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})
	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-current", IPAddress: "127.0.0.45"})
	if err != nil {
		t.Fatalf("authenticate current session: %v", err)
	}
	requestHandler := h.service.RequireAuth(h.controller.RequestEmailVerification)
	cookies := []*http.Cookie{
		{Name: AccessCookieName, Value: tokens.AccessToken},
		{Name: RefreshCookieName, Value: tokens.RefreshToken},
	}

	requestRec := h.doJSON(http.MethodPost, "/auth/email-verification/request", nil, requestHandler, nil, cookies)
	token, _ := h.decodeJSON(requestRec)["verification_token"].(string)
	if token == "" {
		t.Fatal("expected verification token")
	}

	time.Sleep(2500 * time.Millisecond)

	expiredRec := h.doJSON(
		http.MethodPost,
		"/auth/email-verification/confirm",
		map[string]any{"token": token},
		h.controller.VerifyEmail,
		nil,
		nil,
	)
	if expiredRec.Code != http.StatusUnauthorized {
		t.Fatalf("expired verification token status = %d, want %d\nbody:\n%s", expiredRec.Code, http.StatusUnauthorized, expiredRec.Body.String())
	}

	t.Setenv("AUTH_EMAIL_VERIFICATION_TTL", "24h")
	if err := env.Load(); err != nil {
		t.Fatalf("reload env after expiry assertion: %v", err)
	}

	requestRec = h.doJSON(http.MethodPost, "/auth/email-verification/request", nil, requestHandler, nil, cookies)
	token, _ = h.decodeJSON(requestRec)["verification_token"].(string)
	if token == "" {
		t.Fatal("expected second verification token")
	}

	firstUseRec := h.doJSON(
		http.MethodPost,
		"/auth/email-verification/confirm",
		map[string]any{"token": token},
		h.controller.VerifyEmail,
		nil,
		nil,
	)
	if firstUseRec.Code != http.StatusOK {
		t.Fatalf("first verification token use status = %d, want %d\nbody:\n%s", firstUseRec.Code, http.StatusOK, firstUseRec.Body.String())
	}

	reuseRec := h.doJSON(
		http.MethodPost,
		"/auth/email-verification/confirm",
		map[string]any{"token": token},
		h.controller.VerifyEmail,
		nil,
		nil,
	)
	if reuseRec.Code != http.StatusUnauthorized {
		t.Fatalf("reused verification token status = %d, want %d\nbody:\n%s", reuseRec.Code, http.StatusUnauthorized, reuseRec.Body.String())
	}

	reloadedUser, err := h.usersByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload verified user: %v", err)
	}
	reloadedUser.EmailVerifiedAt = nil
	reloadedUser.Active = true
	if err := h.usersSave(context.Background(), reloadedUser); err != nil {
		t.Fatalf("reset user email verification: %v", err)
	}
	requestRec = h.doJSON(http.MethodPost, "/auth/email-verification/request", nil, requestHandler, nil, cookies)
	inactiveToken, _ := h.decodeJSON(requestRec)["verification_token"].(string)
	if inactiveToken == "" {
		t.Fatal("expected inactive verification token")
	}
	reloadedUser.Active = false
	if err := h.usersSave(context.Background(), reloadedUser); err != nil {
		t.Fatalf("deactivate user: %v", err)
	}

	inactiveRec := h.doJSON(
		http.MethodPost,
		"/auth/email-verification/confirm",
		map[string]any{"token": inactiveToken},
		h.controller.VerifyEmail,
		nil,
		nil,
	)
	if inactiveRec.Code != http.StatusUnauthorized {
		t.Fatalf("inactive user verification token status = %d, want %d\nbody:\n%s", inactiveRec.Code, http.StatusUnauthorized, inactiveRec.Body.String())
	}
}

// TestControllerPasswordResetInvalidatesPriorTokenIntegration checks controller password reset invalidates prior token.
func TestControllerPasswordResetInvalidatesPriorTokenIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	firstRequest := h.doJSON(http.MethodPost, "/auth/password-reset/request", map[string]any{"login": "alice"}, h.controller.RequestPasswordReset, nil, nil)
	secondRequest := h.doJSON(http.MethodPost, "/auth/password-reset/request", map[string]any{"login": "alice"}, h.controller.RequestPasswordReset, nil, nil)
	firstToken, _ := h.decodeJSON(firstRequest)["reset_token"].(string)
	secondToken, _ := h.decodeJSON(secondRequest)["reset_token"].(string)
	if firstToken == "" || secondToken == "" {
		t.Fatalf("expected both reset tokens, got first=%q second=%q", firstToken, secondToken)
	}
	if firstToken == secondToken {
		t.Fatal("expected new password reset request to rotate the token")
	}

	staleRec := h.doJSON(
		http.MethodPost,
		"/auth/password-reset/confirm",
		map[string]any{"token": firstToken, "new_password": "New-secret"},
		h.controller.ResetPassword,
		nil,
		nil,
	)
	if staleRec.Code != http.StatusUnauthorized {
		t.Fatalf("stale reset token status = %d, want %d\nbody:\n%s", staleRec.Code, http.StatusUnauthorized, staleRec.Body.String())
	}

	freshRec := h.doJSON(
		http.MethodPost,
		"/auth/password-reset/confirm",
		map[string]any{"token": secondToken, "new_password": "New-secret"},
		h.controller.ResetPassword,
		nil,
		nil,
	)
	if freshRec.Code != http.StatusOK {
		t.Fatalf("fresh reset token status = %d, want %d\nbody:\n%s", freshRec.Code, http.StatusOK, freshRec.Body.String())
	}
}

// TestControllerPasswordResetRejectsExpiredReusedAndInactiveTokensIntegration checks controller password reset rejects expired reused and inactive tokens.
func TestControllerPasswordResetRejectsExpiredReusedAndInactiveTokensIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	t.Setenv("AUTH_PASSWORD_RESET_TTL", "1s")
	if err := env.Load(); err != nil {
		t.Fatalf("reload env: %v", err)
	}
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	requestRec := h.doJSON(http.MethodPost, "/auth/password-reset/request", map[string]any{"login": "alice"}, h.controller.RequestPasswordReset, nil, nil)
	token, _ := h.decodeJSON(requestRec)["reset_token"].(string)
	if token == "" {
		t.Fatal("expected reset token")
	}

	time.Sleep(2500 * time.Millisecond)

	expiredRec := h.doJSON(
		http.MethodPost,
		"/auth/password-reset/confirm",
		map[string]any{"token": token, "new_password": "Better-secret"},
		h.controller.ResetPassword,
		nil,
		nil,
	)
	if expiredRec.Code != http.StatusUnauthorized {
		t.Fatalf("expired reset token status = %d, want %d\nbody:\n%s", expiredRec.Code, http.StatusUnauthorized, expiredRec.Body.String())
	}

	t.Setenv("AUTH_PASSWORD_RESET_TTL", "1h")
	if err := env.Load(); err != nil {
		t.Fatalf("reload env after expiry assertion: %v", err)
	}

	requestRec = h.doJSON(http.MethodPost, "/auth/password-reset/request", map[string]any{"login": "alice"}, h.controller.RequestPasswordReset, nil, nil)
	token, _ = h.decodeJSON(requestRec)["reset_token"].(string)
	if token == "" {
		t.Fatal("expected second reset token")
	}

	firstUseRec := h.doJSON(
		http.MethodPost,
		"/auth/password-reset/confirm",
		map[string]any{"token": token, "new_password": "Best-secret"},
		h.controller.ResetPassword,
		nil,
		nil,
	)
	if firstUseRec.Code != http.StatusOK {
		t.Fatalf("first reset token use status = %d, want %d\nbody:\n%s", firstUseRec.Code, http.StatusOK, firstUseRec.Body.String())
	}

	weakRequest := h.doJSON(http.MethodPost, "/auth/password-reset/request", map[string]any{"login": "alice"}, h.controller.RequestPasswordReset, nil, nil)
	weakToken, _ := h.decodeJSON(weakRequest)["reset_token"].(string)
	if weakToken == "" {
		t.Fatal("expected weak password test reset token")
	}
	weakRec := h.doJSON(
		http.MethodPost,
		"/auth/password-reset/confirm",
		map[string]any{"token": weakToken, "new_password": "short"},
		h.controller.ResetPassword,
		nil,
		nil,
	)
	if weakRec.Code != http.StatusBadRequest {
		t.Fatalf("weak reset password status = %d, want %d\nbody:\n%s", weakRec.Code, http.StatusBadRequest, weakRec.Body.String())
	}
	if got := h.decodeJSON(weakRec)["error"]; got != "password must be at least 8 characters, include an uppercase letter, include a symbol" {
		t.Fatalf("weak reset password error = %#v, want %q", got, "password must be at least 8 characters, include an uppercase letter, include a symbol")
	}

	reuseRec := h.doJSON(
		http.MethodPost,
		"/auth/password-reset/confirm",
		map[string]any{"token": token, "new_password": "Still-secret"},
		h.controller.ResetPassword,
		nil,
		nil,
	)
	if reuseRec.Code != http.StatusUnauthorized {
		t.Fatalf("reused reset token status = %d, want %d\nbody:\n%s", reuseRec.Code, http.StatusUnauthorized, reuseRec.Body.String())
	}

	inactiveRequest := h.doJSON(http.MethodPost, "/auth/password-reset/request", map[string]any{"login": "alice"}, h.controller.RequestPasswordReset, nil, nil)
	inactiveToken, _ := h.decodeJSON(inactiveRequest)["reset_token"].(string)
	if inactiveToken == "" {
		t.Fatal("expected inactive test reset token")
	}
	reloadedUser, err := h.usersByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload user for inactive reset test: %v", err)
	}
	reloadedUser.Active = false
	if err := h.usersSave(context.Background(), reloadedUser); err != nil {
		t.Fatalf("deactivate user: %v", err)
	}

	inactiveRec := h.doJSON(
		http.MethodPost,
		"/auth/password-reset/confirm",
		map[string]any{"token": inactiveToken, "new_password": "Inactive-secret"},
		h.controller.ResetPassword,
		nil,
		nil,
	)
	if inactiveRec.Code != http.StatusUnauthorized {
		t.Fatalf("inactive user reset token status = %d, want %d\nbody:\n%s", inactiveRec.Code, http.StatusUnauthorized, inactiveRec.Body.String())
	}
}

// TestCleanupRemovesExpiredEmailVerificationsPasswordResetsAndLoginAttemptsIntegration checks cleanup removes expired email verifications password resets and login attempts.
func TestCleanupRemovesExpiredEmailVerificationsPasswordResetsAndLoginAttemptsIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})
	now := time.Now().UTC()

	expiredVerification := &EmailVerificationToken{
		UserID:    user.ID,
		TokenHash: "expired-verification-hash",
		ExpiresAt: now.Add(-time.Hour),
	}
	if err := h.verificationsSave(context.Background(), expiredVerification); err != nil {
		t.Fatalf("save expired verification: %v", err)
	}
	activeVerification := &EmailVerificationToken{
		UserID:    user.ID,
		TokenHash: "active-verification-hash",
		ExpiresAt: now.Add(time.Hour),
	}
	if err := h.verificationsSave(context.Background(), activeVerification); err != nil {
		t.Fatalf("save active verification: %v", err)
	}
	expiredReset := &PasswordResetToken{
		UserID:    user.ID,
		TokenHash: "expired-reset-hash",
		ExpiresAt: now.Add(-time.Hour),
	}
	if err := h.resetsSave(context.Background(), expiredReset); err != nil {
		t.Fatalf("save expired reset: %v", err)
	}
	activeReset := &PasswordResetToken{
		UserID:    user.ID,
		TokenHash: "active-reset-hash",
		ExpiresAt: now.Add(time.Hour),
	}
	if err := h.resetsSave(context.Background(), activeReset); err != nil {
		t.Fatalf("save active reset: %v", err)
	}
	expiredAttempt := &LoginAttempt{
		Scope:          "login",
		Identifier:     "expired@example.com",
		IPAddress:      "127.0.0.50",
		FailedAttempts: 3,
		FirstFailedAt:  now.Add(-2 * time.Hour),
		LastFailedAt:   now.Add(-time.Hour),
		BlockedUntil:   ptrTime(now.Add(-time.Minute)),
	}
	if err := h.attemptsSave(context.Background(), expiredAttempt); err != nil {
		t.Fatalf("save expired login attempt: %v", err)
	}
	activeAttempt := &LoginAttempt{
		Scope:          "login",
		Identifier:     "active@example.com",
		IPAddress:      "127.0.0.51",
		FailedAttempts: 2,
		FirstFailedAt:  now.Add(-2 * time.Minute),
		LastFailedAt:   now.Add(-time.Minute),
		BlockedUntil:   ptrTime(now.Add(time.Hour)),
	}
	if err := h.attemptsSave(context.Background(), activeAttempt); err != nil {
		t.Fatalf("save active login attempt: %v", err)
	}

	if err := h.service.Cleanup(context.Background()); err != nil {
		t.Fatalf("run auth cleanup: %v", err)
	}

	if _, err := h.verificationsActiveByTokenHash(context.Background(), expiredVerification.TokenHash, now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expired verification lookup error = %v, want %v", err, sql.ErrNoRows)
	}
	if _, err := h.verificationsActiveByTokenHash(context.Background(), activeVerification.TokenHash, now); err != nil {
		t.Fatalf("active verification lookup: %v", err)
	}
	if _, err := h.resetsActiveByTokenHash(context.Background(), expiredReset.TokenHash, now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expired reset lookup error = %v, want %v", err, sql.ErrNoRows)
	}
	if _, err := h.resetsActiveByTokenHash(context.Background(), activeReset.TokenHash, now); err != nil {
		t.Fatalf("active reset lookup: %v", err)
	}
	if _, err := h.attemptsByScopeIdentifierIP(context.Background(), "login", expiredAttempt.Identifier, expiredAttempt.IPAddress); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expired attempt lookup error = %v, want %v", err, sql.ErrNoRows)
	}
	if _, err := h.attemptsByScopeIdentifierIP(context.Background(), "login", activeAttempt.Identifier, activeAttempt.IPAddress); err != nil {
		t.Fatalf("active attempt lookup: %v", err)
	}
}

// TestControllerLoginReturnsLockedAndRateLimitedStatusesIntegration checks controller login returns locked and rate limited statuses.
func TestControllerLoginReturnsLockedAndRateLimitedStatusesIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	t.Setenv("AUTH_LOGIN_LOCKOUT_ATTEMPTS", "2")
	t.Setenv("AUTH_LOGIN_LOCKOUT_DURATION", "1h")
	t.Setenv("AUTH_LOGIN_RATE_LIMIT_ATTEMPTS", "2")
	t.Setenv("AUTH_LOGIN_RATE_LIMIT_DURATION", "1h")
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	firstWrong := h.doJSON(http.MethodPost, "/auth/login", map[string]any{"login": "alice", "password": "wrong-pass"}, h.controller.Login, nil, nil)
	if firstWrong.Code != http.StatusUnauthorized {
		t.Fatalf("first wrong password status = %d, want %d\nbody:\n%s", firstWrong.Code, http.StatusUnauthorized, firstWrong.Body.String())
	}
	secondWrong := h.doJSON(http.MethodPost, "/auth/login", map[string]any{"login": "alice", "password": "wrong-pass"}, h.controller.Login, nil, nil)
	if secondWrong.Code != http.StatusLocked {
		t.Fatalf("second wrong password status = %d, want %d\nbody:\n%s", secondWrong.Code, http.StatusLocked, secondWrong.Body.String())
	}
	firstMissing := h.doJSON(http.MethodPost, "/auth/login", map[string]any{"login": "missing", "password": "wrong-pass"}, h.controller.Login, nil, nil)
	if firstMissing.Code != http.StatusUnauthorized {
		t.Fatalf("first missing user status = %d, want %d\nbody:\n%s", firstMissing.Code, http.StatusUnauthorized, firstMissing.Body.String())
	}
	secondMissing := h.doJSON(http.MethodPost, "/auth/login", map[string]any{"login": "missing", "password": "wrong-pass"}, h.controller.Login, nil, nil)
	if secondMissing.Code != http.StatusTooManyRequests {
		t.Fatalf("second missing user status = %d, want %d\nbody:\n%s", secondMissing.Code, http.StatusTooManyRequests, secondMissing.Body.String())
	}
}

// TestControllerRevokeSessionRevokesOnlyRequestedOwnedSessionIntegration checks controller revoke session revokes only requested owned session.
func TestControllerRevokeSessionRevokesOnlyRequestedOwnedSessionIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, currentTokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-current", IPAddress: "127.0.0.20"})
	if err != nil {
		t.Fatalf("authenticate current session: %v", err)
	}
	_, otherTokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-other", IPAddress: "127.0.0.21"})
	if err != nil {
		t.Fatalf("authenticate other session: %v", err)
	}

	revokeHandler := h.service.RequireAuth(h.controller.RevokeSession)
	rec := h.doJSON(
		http.MethodPost,
		"/auth/sessions/:id/revoke",
		nil,
		revokeHandler,
		map[string]string{"id": otherTokens.SessionID},
		[]*http.Cookie{
			{Name: AccessCookieName, Value: currentTokens.AccessToken},
			{Name: RefreshCookieName, Value: currentTokens.RefreshToken},
		},
	)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke session status = %d, want %d\nbody:\n%s", rec.Code, http.StatusOK, rec.Body.String())
	}

	currentSession, err := h.sessionsByID(context.Background(), currentTokens.SessionID)
	if err != nil {
		t.Fatalf("load current session: %v", err)
	}
	if currentSession.RevokedAt != nil {
		t.Fatal("expected current session to remain active")
	}

	otherSession, err := h.sessionsByID(context.Background(), otherTokens.SessionID)
	if err != nil {
		t.Fatalf("load other session: %v", err)
	}
	if otherSession.RevokedAt == nil {
		t.Fatal("expected other session to be revoked")
	}
}

// TestControllerChangePasswordRevokesOtherSessionsIntegration checks controller change password revokes other sessions.
func TestControllerChangePasswordRevokesOtherSessionsIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, currentTokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-current", IPAddress: "127.0.0.30"})
	if err != nil {
		t.Fatalf("authenticate current session: %v", err)
	}
	_, otherTokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-other", IPAddress: "127.0.0.31"})
	if err != nil {
		t.Fatalf("authenticate other session: %v", err)
	}
	if _, err := h.sessionsByID(context.Background(), currentTokens.SessionID); err != nil {
		t.Fatalf("prime current session cache: %v", err)
	}
	if _, err := h.sessionsByID(context.Background(), otherTokens.SessionID); err != nil {
		t.Fatalf("prime other session cache: %v", err)
	}

	changePasswordHandler := h.service.RequireAuth(h.controller.ChangePassword)
	rec := h.doJSON(
		http.MethodPost,
		"/auth/change-password",
		map[string]any{
			"current_password": "Secret-pass",
			"new_password":     "new-Secret-pass",
		},
		changePasswordHandler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: currentTokens.AccessToken},
			{Name: RefreshCookieName, Value: currentTokens.RefreshToken},
		},
	)
	if rec.Code != http.StatusOK {
		t.Fatalf("change password status = %d, want %d\nbody:\n%s", rec.Code, http.StatusOK, rec.Body.String())
	}

	currentSession, err := h.sessionsByID(context.Background(), currentTokens.SessionID)
	if err != nil {
		t.Fatalf("load current session: %v", err)
	}
	if currentSession.RevokedAt != nil {
		t.Fatal("expected current session to remain active after password change")
	}

	otherSession, err := h.sessionsByID(context.Background(), otherTokens.SessionID)
	if err != nil {
		t.Fatalf("load other session: %v", err)
	}
	if otherSession.RevokedAt == nil {
		t.Fatal("expected other session to be revoked after password change")
	}

	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-old", IPAddress: "127.0.0.32"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("authenticate old password error = %v, want %v", err, ErrInvalidCredentials)
	}
	if _, _, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "new-Secret-pass", UserAgent: "ua-new", IPAddress: "127.0.0.33"}); err != nil {
		t.Fatalf("authenticate new password: %v", err)
	}
}

// TestControllerChangePasswordRejectsWeakPasswordIntegration checks controller change password rejects weak password.
func TestControllerChangePasswordRejectsWeakPasswordIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-current", IPAddress: "127.0.0.30"})
	if err != nil {
		t.Fatalf("authenticate current session: %v", err)
	}

	changePasswordHandler := h.service.RequireAuth(h.controller.ChangePassword)
	rec := h.doJSON(
		http.MethodPost,
		"/auth/change-password",
		map[string]any{
			"current_password": "Secret-pass",
			"new_password":     "short",
		},
		changePasswordHandler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("change password weak password status = %d, want %d\nbody:\n%s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
	if got := h.decodeJSON(rec)["error"]; got != "password must be at least 8 characters, include an uppercase letter, include a symbol" {
		t.Fatalf("change password weak password error = %#v, want %q", got, "password must be at least 8 characters, include an uppercase letter, include a symbol")
	}
}

// TestControllerUpdateProfileIntegration checks controller update profile.
func TestControllerUpdateProfileIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username:        "alice",
		Email:           "alice@example.com",
		DisplayName:     "Alice Example",
		Password:        "Secret-pass",
		Active:          true,
		EmailVerifiedAt: ptrTime(time.Date(2026, 4, 8, 12, 0, 0, 0, time.UTC)),
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-current", IPAddress: "127.0.0.34"})
	if err != nil {
		t.Fatalf("authenticate current session: %v", err)
	}

	updateProfileHandler := h.service.RequireAuth(h.controller.UpdateProfile)
	rec := h.doJSON(
		http.MethodPost,
		"/auth/profile",
		map[string]any{
			"display_name": "Alice Platform",
			"email":        "alice.platform@example.com",
		},
		updateProfileHandler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if rec.Code != http.StatusOK {
		t.Fatalf("update profile status = %d, want %d\nbody:\n%s", rec.Code, http.StatusOK, rec.Body.String())
	}

	body := h.decodeJSON(rec)
	userMap, ok := body["user"].(map[string]any)
	if !ok {
		t.Fatalf("expected user payload in update profile response, got %#v", body)
	}
	if got := userMap["display_name"]; got != "Alice Platform" {
		t.Fatalf("response display_name = %#v, want %q", got, "Alice Platform")
	}
	if got := userMap["email"]; got != "alice.platform@example.com" {
		t.Fatalf("response email = %#v, want %q", got, "alice.platform@example.com")
	}
	if got := userMap["email_verified_at"]; got != nil {
		t.Fatalf("response email_verified_at = %#v, want nil after email change", got)
	}

	reloadedUser, err := h.usersByIDFresh(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload user: %v", err)
	}
	if reloadedUser.DisplayName != "Alice Platform" {
		t.Fatalf("persisted display_name = %q, want %q", reloadedUser.DisplayName, "Alice Platform")
	}
	if reloadedUser.Email != "alice.platform@example.com" {
		t.Fatalf("persisted email = %q, want %q", reloadedUser.Email, "alice.platform@example.com")
	}
	if reloadedUser.EmailVerifiedAt != nil {
		t.Fatal("expected persisted email_verified_at to be cleared after email change")
	}
}

// TestControllerUpdateProfileRejectsDuplicateEmailIntegration checks controller update profile rejects duplicate email.
func TestControllerUpdateProfileRejectsDuplicateEmailIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username:    "alice",
		Email:       "alice@example.com",
		DisplayName: "Alice Example",
		Password:    "Secret-pass",
		Active:      true,
	})
	h.createUser(t, authIntegrationUserInput{
		Username:    "bob",
		Email:       "bob@example.com",
		DisplayName: "Bob Example",
		Password:    "Secret-pass",
		Active:      true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-current", IPAddress: "127.0.0.35"})
	if err != nil {
		t.Fatalf("authenticate current session: %v", err)
	}

	updateProfileHandler := h.service.RequireAuth(h.controller.UpdateProfile)
	rec := h.doJSON(
		http.MethodPost,
		"/auth/profile",
		map[string]any{
			"display_name": "Alice Example",
			"email":        "bob@example.com",
		},
		updateProfileHandler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if rec.Code != http.StatusConflict {
		t.Fatalf("update profile duplicate email status = %d, want %d\nbody:\n%s", rec.Code, http.StatusConflict, rec.Body.String())
	}
}

// TestLoginSetsSecureCookieDefaultsIntegration checks login sets secure cookie defaults.
func TestLoginSetsSecureCookieDefaultsIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	loginRec := h.doJSON(
		http.MethodPost,
		"/auth/login",
		map[string]any{"login": "alice", "password": "Secret-pass"},
		h.controller.Login,
		nil,
		nil,
	)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status = %d, want %d\nbody:\n%s", loginRec.Code, http.StatusOK, loginRec.Body.String())
	}

	for _, name := range []string{AccessCookieName, RefreshCookieName} {
		cookie := h.cookie(loginRec, name)
		if cookie == nil {
			t.Fatalf("expected %s cookie", name)
		}
		if !cookie.HttpOnly {
			t.Fatalf("%s HttpOnly = false, want true", name)
		}
		if cookie.SameSite != http.SameSiteLaxMode {
			t.Fatalf("%s SameSite = %v, want %v", name, cookie.SameSite, http.SameSiteLaxMode)
		}
		if cookie.Path != "/" {
			t.Fatalf("%s Path = %q, want %q", name, cookie.Path, "/")
		}
		if cookie.Secure {
			t.Fatalf("%s Secure = true, want false for local test harness", name)
		}
	}
}

// TestControllerRegisterCreatesSessionAndReturnsUserIntegration checks controller register creates session and returns user.
func TestControllerRegisterCreatesSessionAndReturnsUserIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)

	rec := h.doJSON(
		http.MethodPost,
		"/auth/register",
		map[string]any{
			"display_name": "Alice Example",
			"email":        "alice@example.com",
			"password":     "Secret-pass",
		},
		h.controller.Register,
		nil,
		nil,
	)
	if rec.Code != http.StatusOK {
		t.Fatalf("register status = %d, want %d\nbody:\n%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if h.cookie(rec, AccessCookieName) == nil || h.cookie(rec, RefreshCookieName) == nil {
		t.Fatalf("expected auth cookies after register, got %#v", rec.Result().Cookies())
	}

	body := h.decodeJSON(rec)
	userMap, ok := body["user"].(map[string]any)
	if !ok {
		t.Fatalf("expected user payload in register response, got %#v", body)
	}
	if got := userMap["display_name"]; got != "Alice Example" {
		t.Fatalf("register display_name = %#v, want %q", got, "Alice Example")
	}
	if got := userMap["email"]; got != "alice@example.com" {
		t.Fatalf("register email = %#v, want %q", got, "alice@example.com")
	}
	if got := userMap["username"]; got != "alice@example.com" {
		t.Fatalf("register username = %#v, want %q", got, "alice@example.com")
	}

	user, err := h.usersByEmail(context.Background(), "alice@example.com")
	if err != nil {
		t.Fatalf("reload registered user: %v", err)
	}
	if user.LastLoginAt == nil || user.LastSeenAt == nil {
		t.Fatal("expected register flow to stamp last_login_at and last_seen_at")
	}
}

// TestControllerRegisterRequiresEmailVerificationIntegration checks controller register requires email verification.
func TestControllerRegisterRequiresEmailVerificationIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	t.Setenv("AUTH_REGISTER_REQUIRES_EMAIL_VERIFICATION", "true")

	rec := h.doJSON(
		http.MethodPost,
		"/auth/register",
		map[string]any{
			"display_name": "Alice Example",
			"email":        "alice@example.com",
			"password":     "Secret-pass",
		},
		h.controller.Register,
		nil,
		nil,
	)
	if rec.Code != http.StatusOK {
		t.Fatalf("register requires verification status = %d, want %d\nbody:\n%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if h.cookie(rec, AccessCookieName) != nil || h.cookie(rec, RefreshCookieName) != nil {
		t.Fatalf("expected no auth cookies when registration requires email verification, got %#v", rec.Result().Cookies())
	}

	body := h.decodeJSON(rec)
	if got := body["requires_email_verification"]; got != true {
		t.Fatalf("requires_email_verification = %#v, want true", got)
	}
	if token, _ := body["verification_token"].(string); token == "" {
		t.Fatalf("expected verification_token in local register response, got %#v", body)
	}

	user, err := h.usersByEmail(context.Background(), "alice@example.com")
	if err != nil {
		t.Fatalf("reload registered user: %v", err)
	}
	if user.LastLoginAt != nil || user.LastSeenAt != nil {
		t.Fatalf("expected register-with-verification not to stamp last_login_at/last_seen_at, got last_login_at=%v last_seen_at=%v", user.LastLoginAt, user.LastSeenAt)
	}
	if user.EmailVerifiedAt != nil {
		t.Fatalf("expected new user email to start unverified, got %v", user.EmailVerifiedAt)
	}
}

// TestControllerRegisterRejectsDuplicateEmailIntegration checks controller register rejects duplicate email.
func TestControllerRegisterRejectsDuplicateEmailIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	h.createUser(t, authIntegrationUserInput{
		Username:    "alice",
		Email:       "alice@example.com",
		DisplayName: "Alice Example",
		Password:    "Secret-pass",
		Active:      true,
	})

	rec := h.doJSON(
		http.MethodPost,
		"/auth/register",
		map[string]any{
			"display_name": "Another Alice",
			"email":        "alice@example.com",
			"password":     "Secret-pass",
		},
		h.controller.Register,
		nil,
		nil,
	)
	if rec.Code != http.StatusConflict {
		t.Fatalf("register duplicate email status = %d, want %d\nbody:\n%s", rec.Code, http.StatusConflict, rec.Body.String())
	}
}

// TestControllerRegisterRejectsDuplicateUsernameIntegration checks controller register rejects duplicate username.
func TestControllerRegisterRejectsDuplicateUsernameIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	h.createUser(t, authIntegrationUserInput{
		Username:    "alice",
		Email:       "alice@example.com",
		DisplayName: "Alice Example",
		Password:    "Secret-pass",
		Active:      true,
	})

	rec := h.doJSON(
		http.MethodPost,
		"/auth/register",
		map[string]any{
			"username":     "alice",
			"display_name": "Another Alice",
			"email":        "another@example.com",
			"password":     "Secret-pass",
		},
		h.controller.Register,
		nil,
		nil,
	)
	if rec.Code != http.StatusConflict {
		t.Fatalf("register duplicate username status = %d, want %d\nbody:\n%s", rec.Code, http.StatusConflict, rec.Body.String())
	}
}

// TestControllerRegisterRejectsWeakPasswordIntegration checks controller register rejects weak password.
func TestControllerRegisterRejectsWeakPasswordIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)

	rec := h.doJSON(
		http.MethodPost,
		"/auth/register",
		map[string]any{
			"display_name": "Alice Example",
			"email":        "alice@example.com",
			"password":     "short",
		},
		h.controller.Register,
		nil,
		nil,
	)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("register weak password status = %d, want %d\nbody:\n%s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
	body := h.decodeJSON(rec)
	if got := body["error"]; got != "password must be at least 8 characters, include an uppercase letter, include a symbol" {
		t.Fatalf("register weak password error = %#v, want %q", got, "password must be at least 8 characters, include an uppercase letter, include a symbol")
	}
}

// TestRequireAuthRejectsTamperedRefreshCookieIntegration checks require auth rejects tampered refresh cookie.
func TestRequireAuthRejectsTamperedRefreshCookieIntegration(t *testing.T) {
	t.Setenv("AUTH_ACCESS_TOKEN_TTL", "5ms")
	t.Setenv("AUTH_SESSION_TTL", "30m")

	h := newAuthIntegrationHarness(t)
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "alice", Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	time.Sleep(25 * time.Millisecond)

	handler := h.service.RequireAuth(func(r web.Context) error {
		return r.JSON(http.StatusOK, map[string]any{"ok": true})
	})
	rec := h.doJSON(
		http.MethodGet,
		"/hello",
		nil,
		handler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken + "tampered"},
		},
	)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("tampered refresh status = %d, want %d\nbody:\n%s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == AccessCookieName || cookie.Name == RefreshCookieName {
			t.Fatalf("unexpected auth cookie mutation on tampered-refresh middleware 401: %+v", cookie)
		}
	}
}

// TestRequireAuthRejectsRevokedSessionIntegration checks require auth rejects revoked session.
func TestRequireAuthRejectsRevokedSessionIntegration(t *testing.T) {
	t.Setenv("AUTH_ACCESS_TOKEN_TTL", "5ms")
	t.Setenv("AUTH_SESSION_TTL", "30m")

	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if err := h.sessionsRevoke(context.Background(), tokens.SessionID, time.Now().UTC()); err != nil {
		t.Fatalf("revoke session: %v", err)
	}

	time.Sleep(25 * time.Millisecond)

	handler := h.service.RequireAuth(func(r web.Context) error {
		return r.JSON(http.StatusOK, map[string]any{"ok": true})
	})
	rec := h.doJSON(
		http.MethodGet,
		"/hello",
		nil,
		handler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked session status = %d, want %d\nbody:\n%s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == AccessCookieName || cookie.Name == RefreshCookieName {
			t.Fatalf("unexpected auth cookie mutation on revoked-session middleware 401: %+v", cookie)
		}
	}
}

// TestRequireAuthRejectsIdleExpiredSessionIntegration checks require auth rejects idle expired session.
func TestRequireAuthRejectsIdleExpiredSessionIntegration(t *testing.T) {
	t.Setenv("AUTH_ACCESS_TOKEN_TTL", "30m")
	t.Setenv("AUTH_SESSION_TTL", "30m")
	t.Setenv("AUTH_SESSION_IDLE_TTL", "1s")

	h := newAuthIntegrationHarness(t)
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "alice", Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	time.Sleep(2500 * time.Millisecond)

	handler := h.service.RequireAuth(func(r web.Context) error {
		return r.JSON(http.StatusOK, map[string]any{"ok": true})
	})
	rec := h.doJSON(
		http.MethodGet,
		"/hello",
		nil,
		handler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("idle-expired session status = %d, want %d\nbody:\n%s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
}

// TestRequireAuthSkipsLastSeenWriteWhenFreshIntegration checks require auth skips last seen write when fresh.
func TestRequireAuthSkipsLastSeenWriteWhenFreshIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	originalSession, err := h.sessionsByIDFresh(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("load original session: %v", err)
	}
	originalUser, err := h.usersByIDFresh(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("load original user: %v", err)
	}
	if originalSession.LastSeenAt == nil || originalUser.LastSeenAt == nil {
		t.Fatal("expected last_seen_at to be set after login")
	}

	handler := h.service.RequireAuth(func(r web.Context) error {
		return r.JSON(http.StatusOK, map[string]any{"ok": true})
	})
	rec := h.doJSON(
		http.MethodGet,
		"/hello",
		nil,
		handler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if rec.Code != http.StatusOK {
		t.Fatalf("fresh access auth status = %d, want %d\nbody:\n%s", rec.Code, http.StatusOK, rec.Body.String())
	}

	reloadedSession, err := h.sessionsByIDFresh(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("reload session: %v", err)
	}
	reloadedUser, err := h.usersByIDFresh(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload user: %v", err)
	}
	if reloadedSession.LastSeenAt == nil || reloadedUser.LastSeenAt == nil {
		t.Fatal("expected reloaded last_seen_at values")
	}
	if !timesEqualAtStoredPrecision(reloadedSession.LastSeenAt.UTC(), originalSession.LastSeenAt.UTC()) {
		t.Fatalf("session last_seen_at changed for fresh request: got %v want %v", reloadedSession.LastSeenAt, originalSession.LastSeenAt)
	}
	if !timesEqualAtStoredPrecision(reloadedUser.LastSeenAt.UTC(), originalUser.LastSeenAt.UTC()) {
		t.Fatalf("user last_seen_at changed for fresh request: got %v want %v", reloadedUser.LastSeenAt, originalUser.LastSeenAt)
	}
}

// TestRequireAuthRejectsStaleSessionCacheIntegration checks changes made outside the application cache.
func TestRequireAuthRejectsStaleSessionCacheIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})
	for _, state := range []string{"revoked", "expired"} {
		t.Run(state, func(t *testing.T) {
			ctx := t.Context()
			_, tokens, err := h.service.Authenticate(ctx, AuthenticateInput{
				Login:     user.Username,
				Password:  "Secret-pass",
				UserAgent: "ua-one",
				IPAddress: "127.0.0.1",
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.sessionsByID(ctx, tokens.SessionID); err != nil {
				t.Fatal(err)
			}

			q := h.db.Query[AuthSession]().WhereID(tokens.SessionID)
			now := time.Now().UTC()
			var affected int64
			if state == "revoked" {
				affected, err = q.Update(ctx, orm.Changes(AuthSessions().RevokedAt.Set(now)))
			} else {
				affected, err = q.Update(ctx, orm.Changes(AuthSessions().ExpiresAt.Set(now.Add(-time.Hour))))
			}
			if err != nil || affected != 1 {
				t.Fatalf("update session affected %d rows, want 1, error %v", affected, err)
			}
			snapshot, ok, err := cache.Get[cachedSession](ctx, h.cache, cacheSessionKey(tokens.SessionID))
			if err != nil || !ok || snapshot.ID != tokens.SessionID || snapshot.RevokedAt != nil || !snapshot.ExpiresAt.After(now) {
				t.Fatalf("expected an active cached snapshot, cache hit %v, error %v", ok, err)
			}
			handler := h.service.RequireAuth(func(r web.Context) error {
				t.Fatal("stale session reached the protected handler")
				return nil
			})
			rec := h.doJSON(http.MethodGet, "/hello", nil, handler, nil, []*http.Cookie{
				{Name: AccessCookieName, Value: tokens.AccessToken},
			})
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("got status %d, want 401", rec.Code)
			}
		})
	}
}

// TestRequireAuthPersistsLastSeenWhenStaleIntegration checks require auth persists last seen when stale.
func TestRequireAuthPersistsLastSeenWhenStaleIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	staleSeenAt := time.Now().UTC().Add(-(lastSeenWriteInterval + time.Minute))
	session, err := h.sessionsByID(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("load session: %v", err)
	}
	session.LastSeenAt = &staleSeenAt
	if err := h.sessionsSave(context.Background(), session); err != nil {
		t.Fatalf("persist stale session: %v", err)
	}

	reloadedUser, err := h.usersByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("load user: %v", err)
	}
	reloadedUser.LastSeenAt = &staleSeenAt
	if err := h.usersSave(context.Background(), reloadedUser); err != nil {
		t.Fatalf("persist stale user: %v", err)
	}

	handler := h.service.RequireAuth(func(r web.Context) error {
		return r.JSON(http.StatusOK, map[string]any{"ok": true})
	})
	before := time.Now().UTC()
	rec := h.doJSON(
		http.MethodGet,
		"/hello",
		nil,
		handler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if rec.Code != http.StatusOK {
		t.Fatalf("stale access auth status = %d, want %d\nbody:\n%s", rec.Code, http.StatusOK, rec.Body.String())
	}

	updatedSession, err := h.sessionsByIDFresh(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("reload updated session: %v", err)
	}
	updatedUser, err := h.usersByIDFresh(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload updated user: %v", err)
	}
	if updatedSession.LastSeenAt == nil || updatedUser.LastSeenAt == nil {
		t.Fatal("expected updated last_seen_at values")
	}
	lowerBound := before.Add(-time.Second)
	if !updatedSession.LastSeenAt.After(staleSeenAt) || updatedSession.LastSeenAt.Before(lowerBound) {
		t.Fatalf("session last_seen_at = %v, want refreshed after %v and near %v", updatedSession.LastSeenAt, staleSeenAt, before)
	}
	if !updatedUser.LastSeenAt.After(staleSeenAt) || updatedUser.LastSeenAt.Before(lowerBound) {
		t.Fatalf("user last_seen_at = %v, want refreshed after %v and near %v", updatedUser.LastSeenAt, staleSeenAt, before)
	}
}

// TestRequireAuthKeepsSessionAliveWhenIdleTTLIsShortIntegration checks require auth keeps session alive when idle ttlis short.
func TestRequireAuthKeepsSessionAliveWhenIdleTTLIsShortIntegration(t *testing.T) {
	t.Setenv("AUTH_ACCESS_TOKEN_TTL", "30m")
	t.Setenv("AUTH_SESSION_TTL", "30m")
	t.Setenv("AUTH_SESSION_IDLE_TTL", "500ms")

	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	handler := h.service.RequireAuth(func(r web.Context) error {
		return r.JSON(http.StatusOK, map[string]any{"ok": true})
	})

	time.Sleep(200 * time.Millisecond)
	first := h.doJSON(
		http.MethodGet,
		"/hello",
		nil,
		handler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if first.Code != http.StatusOK {
		t.Fatalf("first keepalive status = %d, want %d\nbody:\n%s", first.Code, http.StatusOK, first.Body.String())
	}

	time.Sleep(200 * time.Millisecond)
	second := h.doJSON(
		http.MethodGet,
		"/hello",
		nil,
		handler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if second.Code != http.StatusOK {
		t.Fatalf("second keepalive status = %d, want %d\nbody:\n%s", second.Code, http.StatusOK, second.Body.String())
	}
}

// TestLogoutAllRevokesEverySessionForUserIntegration checks logout all revokes every session for user.
func TestLogoutAllRevokesEverySessionForUserIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, firstTokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate first session: %v", err)
	}
	_, secondTokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-two", IPAddress: "127.0.0.2"})
	if err != nil {
		t.Fatalf("authenticate second session: %v", err)
	}

	ctx, _ := h.newContext(http.MethodPost, "/auth/logout-all", nil, []*http.Cookie{
		{Name: AccessCookieName, Value: secondTokens.AccessToken},
		{Name: RefreshCookieName, Value: secondTokens.RefreshToken},
	}, nil)
	if err := h.service.LogoutAll(ctx); err != nil {
		t.Fatalf("logout all: %v", err)
	}

	firstSession, err := h.sessionsByID(context.Background(), firstTokens.SessionID)
	if err != nil {
		t.Fatalf("load first session: %v", err)
	}
	if firstSession.RevokedAt == nil {
		t.Fatal("expected first session to be revoked by logout all")
	}

	secondSession, err := h.sessionsByID(context.Background(), secondTokens.SessionID)
	if err != nil {
		t.Fatalf("load second session: %v", err)
	}
	if secondSession.RevokedAt == nil {
		t.Fatal("expected second session to be revoked by logout all")
	}
}

// TestRequireAuthRejectsInactiveUserWithValidSessionIntegration checks require auth rejects inactive user with valid session.
func TestRequireAuthRejectsInactiveUserWithValidSessionIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if _, err := h.usersActive(context.Background(), user.ID); err != nil {
		t.Fatalf("prime user security cache: %v", err)
	}

	user.Active = false
	if err := h.usersSave(context.Background(), user); err != nil {
		t.Fatalf("deactivate user: %v", err)
	}

	handler := h.service.RequireAuth(func(r web.Context) error {
		return r.JSON(http.StatusOK, map[string]any{"ok": true})
	})
	rec := h.doJSON(
		http.MethodGet,
		"/hello",
		nil,
		handler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("inactive user status = %d, want %d\nbody:\n%s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == AccessCookieName || cookie.Name == RefreshCookieName {
			t.Fatalf("unexpected auth cookie mutation on inactive-user middleware 401: %+v", cookie)
		}
	}
}

// TestRefreshRejectsReplayedRefreshTokenIntegration checks refresh rejects replayed refresh token.
func TestRefreshRejectsReplayedRefreshTokenIntegration(t *testing.T) {
	t.Setenv("AUTH_ACCESS_TOKEN_TTL", "5ms")
	t.Setenv("AUTH_SESSION_TTL", "30m")

	h := newAuthIntegrationHarness(t)
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "alice", Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	originalSession, err := h.sessionsByID(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("load original session: %v", err)
	}
	if originalSession.RefreshRotatedAt != nil {
		t.Fatalf("original session refresh_rotated_at = %v, want nil", originalSession.RefreshRotatedAt)
	}

	time.Sleep(25 * time.Millisecond)

	initialCookies := []*http.Cookie{
		{Name: AccessCookieName, Value: tokens.AccessToken},
		{Name: RefreshCookieName, Value: tokens.RefreshToken},
	}

	firstRefreshRec := h.doJSON(http.MethodPost, "/auth/refresh", nil, h.controller.Refresh, nil, initialCookies)
	if firstRefreshRec.Code != http.StatusOK {
		t.Fatalf("first refresh status = %d, want %d\nbody:\n%s", firstRefreshRec.Code, http.StatusOK, firstRefreshRec.Body.String())
	}
	rotatedSession, err := h.sessionsByIDFresh(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("load rotated session: %v", err)
	}
	if rotatedSession.RefreshRotatedAt == nil {
		t.Fatal("expected explicit refresh to set refresh_rotated_at")
	}
	if !timeAtOrAfterStoredPrecision(rotatedSession.RefreshRotatedAt.UTC(), originalSession.CreatedAt.UTC()) {
		t.Fatalf("refresh_rotated_at = %v, want at or after created_at %v at stored precision", rotatedSession.RefreshRotatedAt.UTC(), originalSession.CreatedAt.UTC())
	}

	replayRec := h.doJSON(http.MethodPost, "/auth/refresh", nil, h.controller.Refresh, nil, initialCookies)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed refresh status = %d, want %d\nbody:\n%s", replayRec.Code, http.StatusUnauthorized, replayRec.Body.String())
	}
	for _, cookie := range replayRec.Result().Cookies() {
		if cookie.Name == AccessCookieName || cookie.Name == RefreshCookieName {
			t.Fatalf("unexpected auth cookie mutation on replayed refresh 401: %+v", cookie)
		}
	}
}

// TestRefreshRejectsIdleExpiredSessionIntegration checks refresh rejects idle expired session.
func TestRefreshRejectsIdleExpiredSessionIntegration(t *testing.T) {
	t.Setenv("AUTH_ACCESS_TOKEN_TTL", "1s")
	t.Setenv("AUTH_SESSION_TTL", "30m")
	t.Setenv("AUTH_SESSION_IDLE_TTL", "1s")

	h := newAuthIntegrationHarness(t)
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "alice", Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	time.Sleep(2500 * time.Millisecond)

	rec := h.doJSON(
		http.MethodPost,
		"/auth/refresh",
		nil,
		h.controller.Refresh,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("idle-expired refresh status = %d, want %d\nbody:\n%s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == AccessCookieName || cookie.Name == RefreshCookieName {
			t.Fatalf("unexpected auth cookie mutation on idle-expired refresh 401: %+v", cookie)
		}
	}
}

// TestRequireAuthUsesCachedUserForAccessCookieIntegration checks require auth uses cached user for access cookie.
func TestRequireAuthUsesCachedUserForAccessCookieIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	cachedUser, err := h.usersByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("prime cached user: %v", err)
	}

	db := h.db
	if _, err := db.Query[User]().WhereID(user.ID).Update(context.Background(), orm.Changes(User{}.Columns().DisplayName.Set("Changed In DB"))); err != nil {
		t.Fatalf("update user directly: %v", err)
	}

	handler := h.service.RequireAuth(func(r web.Context) error {
		current := CurrentUser(r)
		if current == nil {
			t.Fatal("expected current user in auth middleware")
		}
		return r.JSON(http.StatusOK, map[string]any{
			"ok":           true,
			"display_name": current.DisplayName,
		})
	})
	rec := h.doJSON(
		http.MethodGet,
		"/hello",
		nil,
		handler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if rec.Code != http.StatusOK {
		t.Fatalf("cached access auth status = %d, want %d\nbody:\n%s", rec.Code, http.StatusOK, rec.Body.String())
	}

	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got := payload["display_name"]; got != cachedUser.DisplayName {
		t.Fatalf("display_name = %v, want cached value %q", got, cachedUser.DisplayName)
	}
}

// TestRequireAuthRefreshFallbackUsesCachedUserIntegration checks require auth refresh fallback uses cached user.
func TestRequireAuthRefreshFallbackUsesCachedUserIntegration(t *testing.T) {
	t.Setenv("AUTH_ACCESS_TOKEN_TTL", "1s")
	t.Setenv("AUTH_SESSION_TTL", "30m")

	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	cachedUser, err := h.usersByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("prime cached user: %v", err)
	}

	db := h.db
	if _, err := db.Query[User]().WhereID(user.ID).Update(context.Background(), orm.Changes(User{}.Columns().DisplayName.Set("Changed In DB"))); err != nil {
		t.Fatalf("update user directly: %v", err)
	}

	time.Sleep(1200 * time.Millisecond)

	handler := h.service.RequireAuth(func(r web.Context) error {
		current := CurrentUser(r)
		if current == nil {
			t.Fatal("expected current user in auth middleware")
		}
		return r.JSON(http.StatusOK, map[string]any{
			"ok":           true,
			"display_name": current.DisplayName,
		})
	})
	rec := h.doJSON(
		http.MethodGet,
		"/hello",
		nil,
		handler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh-fallback auth status = %d, want %d\nbody:\n%s", rec.Code, http.StatusOK, rec.Body.String())
	}

	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got := payload["display_name"]; got != cachedUser.DisplayName {
		t.Fatalf("display_name = %v, want cached value %q", got, cachedUser.DisplayName)
	}
}

// TestRequireAuthRefreshesExpiredAccessTokenIntegration checks require auth refreshes expired access token.
func TestRequireAuthRefreshesExpiredAccessTokenIntegration(t *testing.T) {
	t.Setenv("AUTH_ACCESS_TOKEN_TTL", "1s")
	t.Setenv("AUTH_SESSION_TTL", "30m")

	h := newAuthIntegrationHarness(t)
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "alice", Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	originalSession, err := h.sessionsByID(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("load session: %v", err)
	}
	originalRefreshHash := originalSession.RefreshTokenHash

	time.Sleep(1200 * time.Millisecond)

	handler := h.service.RequireAuth(func(r web.Context) error {
		user := CurrentUser(r)
		if user == nil {
			t.Fatal("expected current user in auth middleware")
		}
		return r.JSON(http.StatusOK, map[string]any{"ok": true, "username": user.Username})
	})
	rec := h.doJSON(
		http.MethodGet,
		"/hello",
		nil,
		handler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: tokens.AccessToken},
			{Name: RefreshCookieName, Value: tokens.RefreshToken},
		},
	)
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh-through-middleware status = %d, want %d\nbody:\n%s", rec.Code, http.StatusOK, rec.Body.String())
	}

	refreshedRefresh := h.cookie(rec, RefreshCookieName)
	if refreshedRefresh != nil && refreshedRefresh.Value != tokens.RefreshToken {
		t.Fatal("expected middleware refresh to preserve refresh cookie when reissued")
	}

	updatedSession, err := h.sessionsByID(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("load updated session: %v", err)
	}
	if updatedSession.RefreshTokenHash != originalRefreshHash {
		t.Fatal("expected middleware refresh to preserve refresh token hash")
	}
	if updatedSession.RefreshRotatedAt != nil {
		t.Fatalf("middleware refresh refresh_rotated_at = %v, want nil", updatedSession.RefreshRotatedAt)
	}
	if updatedSession.LastSeenAt == nil {
		t.Fatal("expected session last_seen_at to be updated")
	}

	reloadedUser, err := h.usersByID(context.Background(), updatedSession.UserID)
	if err != nil {
		t.Fatalf("reload user after refresh: %v", err)
	}
	if reloadedUser.LastSeenAt == nil {
		t.Fatal("expected user last_seen_at to be updated on refresh")
	}
}

// TestRequireAuthAllowsProtectedRequestsAfterConcurrentRefreshRotationIntegration checks require auth allows protected requests after concurrent refresh rotation.
func TestRequireAuthAllowsProtectedRequestsAfterConcurrentRefreshRotationIntegration(t *testing.T) {
	t.Setenv("AUTH_ACCESS_TOKEN_TTL", "1s")
	t.Setenv("AUTH_SESSION_TTL", "30m")

	h := newAuthIntegrationHarness(t)
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{
		Login:     "alice",
		Password:  "Secret-pass",
		UserAgent: "ua-one",
		IPAddress: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	time.Sleep(1200 * time.Millisecond)

	initialCookies := []*http.Cookie{
		{Name: AccessCookieName, Value: tokens.AccessToken},
		{Name: RefreshCookieName, Value: tokens.RefreshToken},
	}

	refreshRec := h.doJSON(http.MethodPost, "/auth/refresh", nil, h.controller.Refresh, nil, initialCookies)
	if refreshRec.Code != http.StatusOK {
		t.Fatalf("refresh status = %d, want %d\nbody:\n%s", refreshRec.Code, http.StatusOK, refreshRec.Body.String())
	}
	rotatedSession, err := h.sessionsByIDFresh(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("load rotated session: %v", err)
	}
	if rotatedSession.RefreshRotatedAt == nil {
		t.Fatal("expected explicit refresh to set refresh_rotated_at")
	}

	protected := h.service.RequireAuth(func(r web.Context) error {
		user := CurrentUser(r)
		if user == nil {
			t.Fatal("expected current user in protected handler")
		}
		return r.JSON(http.StatusOK, map[string]any{"ok": true, "username": user.Username})
	})

	const concurrentRequests = 6
	var wg sync.WaitGroup
	type result struct {
		code int
		body string
	}
	results := make([]result, concurrentRequests)
	start := make(chan struct{})

	for i := 0; i < concurrentRequests; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			rec := h.doJSON(http.MethodGet, "/hello", nil, protected, nil, initialCookies)
			results[idx] = result{
				code: rec.Code,
				body: rec.Body.String(),
			}
		}(i)
	}

	close(start)
	wg.Wait()

	for i, rec := range results {
		if rec.code != http.StatusOK {
			t.Fatalf("protected request %d status = %d, want %d\nbody:\n%s", i, rec.code, http.StatusOK, rec.body)
		}
	}
	recoveredSession, err := h.sessionsByIDFresh(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("load recovered session: %v", err)
	}
	if recoveredSession.RefreshRotatedAt == nil {
		t.Fatal("expected refresh_rotated_at to remain set after stale middleware recovery")
	}
	if !recoveredSession.RefreshRotatedAt.UTC().Equal(rotatedSession.RefreshRotatedAt.UTC()) {
		t.Fatalf("refresh_rotated_at = %v, want unchanged %v", recoveredSession.RefreshRotatedAt.UTC(), rotatedSession.RefreshRotatedAt.UTC())
	}

	replayRec := h.doJSON(http.MethodPost, "/auth/refresh", nil, h.controller.Refresh, nil, initialCookies)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("stale refresh replay status = %d, want %d\nbody:\n%s", replayRec.Code, http.StatusUnauthorized, replayRec.Body.String())
	}
}

// TestRequireAuthAllowsRepeatedExpiredAccessCyclesIntegration checks require auth allows repeated expired access cycles.
func TestRequireAuthAllowsRepeatedExpiredAccessCyclesIntegration(t *testing.T) {
	t.Setenv("AUTH_ACCESS_TOKEN_TTL", "1s")
	t.Setenv("AUTH_SESSION_TTL", "30m")

	h := newAuthIntegrationHarness(t)
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{
		Login:     "alice",
		Password:  "Secret-pass",
		UserAgent: "ua-one",
		IPAddress: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	protected := h.service.RequireAuth(func(r web.Context) error {
		user := CurrentUser(r)
		if user == nil {
			t.Fatal("expected current user in protected handler")
		}
		return r.JSON(http.StatusOK, map[string]any{"ok": true, "username": user.Username})
	})

	cookies := []*http.Cookie{
		{Name: AccessCookieName, Value: tokens.AccessToken},
		{Name: RefreshCookieName, Value: tokens.RefreshToken},
	}

	for cycle := 0; cycle < 2; cycle++ {
		time.Sleep(1200 * time.Millisecond)
		rec := h.doJSON(http.MethodGet, "/hello", nil, protected, nil, cookies)
		if rec.Code != http.StatusOK {
			t.Fatalf("cycle %d protected status = %d, want %d\nbody:\n%s", cycle, rec.Code, http.StatusOK, rec.Body.String())
		}
		updatedAccess := h.cookie(rec, AccessCookieName)
		updatedRefresh := h.cookie(rec, RefreshCookieName)
		if updatedAccess == nil || strings.TrimSpace(updatedAccess.Value) == "" {
			t.Fatalf("cycle %d expected refreshed access cookie", cycle)
		}
		if updatedRefresh == nil || strings.TrimSpace(updatedRefresh.Value) == "" {
			t.Fatalf("cycle %d expected refresh cookie", cycle)
		}
		cookies = []*http.Cookie{
			{Name: AccessCookieName, Value: updatedAccess.Value},
			{Name: RefreshCookieName, Value: updatedRefresh.Value},
		}
	}
}

// TestRequireAuthAllowsProtectedRequestsWithStaleBrowserRefreshCookieIntegration checks require auth allows protected requests with stale browser refresh cookie.
func TestRequireAuthAllowsProtectedRequestsWithStaleBrowserRefreshCookieIntegration(t *testing.T) {
	t.Setenv("AUTH_ACCESS_TOKEN_TTL", "1s")
	t.Setenv("AUTH_SESSION_TTL", "30m")

	h := newAuthIntegrationHarness(t)
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{
		Login:     "alice",
		Password:  "Secret-pass",
		UserAgent: "ua-one",
		IPAddress: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	initialCookies := []*http.Cookie{
		{Name: AccessCookieName, Value: tokens.AccessToken},
		{Name: RefreshCookieName, Value: tokens.RefreshToken},
	}

	time.Sleep(1200 * time.Millisecond)

	refreshRec := h.doJSON(http.MethodPost, "/auth/refresh", nil, h.controller.Refresh, nil, initialCookies)
	if refreshRec.Code != http.StatusOK {
		t.Fatalf("refresh status = %d, want %d\nbody:\n%s", refreshRec.Code, http.StatusOK, refreshRec.Body.String())
	}

	protected := h.service.RequireAuth(func(r web.Context) error {
		user := CurrentUser(r)
		if user == nil {
			t.Fatal("expected current user in protected handler")
		}
		return r.JSON(http.StatusOK, map[string]any{"ok": true, "username": user.Username})
	})

	time.Sleep(1200 * time.Millisecond)

	const concurrentRequests = 4
	var wg sync.WaitGroup
	type result struct {
		code int
		body string
	}
	results := make([]result, concurrentRequests)
	start := make(chan struct{})

	for i := 0; i < concurrentRequests; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			rec := h.doJSON(http.MethodGet, "/hello", nil, protected, nil, initialCookies)
			results[idx] = result{
				code: rec.Code,
				body: rec.Body.String(),
			}
		}(i)
	}

	close(start)
	wg.Wait()

	for i, rec := range results {
		if rec.code != http.StatusOK {
			t.Fatalf("stale browser request %d status = %d, want %d\nbody:\n%s", i, rec.code, http.StatusOK, rec.body)
		}
	}
}

// TestRequireAuthStaleRefreshRecoveryDoesNotOverwriteRotatedRefreshCookieIntegration checks require auth stale refresh recovery does not overwrite rotated refresh cookie.
func TestRequireAuthStaleRefreshRecoveryDoesNotOverwriteRotatedRefreshCookieIntegration(t *testing.T) {
	t.Setenv("AUTH_ACCESS_TOKEN_TTL", "1s")
	t.Setenv("AUTH_SESSION_TTL", "30m")

	h := newAuthIntegrationHarness(t)
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{
		Login:     "alice",
		Password:  "Secret-pass",
		UserAgent: "ua-one",
		IPAddress: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	initialCookies := []*http.Cookie{
		{Name: AccessCookieName, Value: tokens.AccessToken},
		{Name: RefreshCookieName, Value: tokens.RefreshToken},
	}

	time.Sleep(1200 * time.Millisecond)

	refreshRec := h.doJSON(http.MethodPost, "/auth/refresh", nil, h.controller.Refresh, nil, initialCookies)
	if refreshRec.Code != http.StatusOK {
		t.Fatalf("refresh status = %d, want %d\nbody:\n%s", refreshRec.Code, http.StatusOK, refreshRec.Body.String())
	}
	rotatedSession, err := h.sessionsByIDFresh(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("load rotated session: %v", err)
	}
	if rotatedSession.RefreshRotatedAt == nil {
		t.Fatal("expected explicit refresh to set refresh_rotated_at")
	}
	rotatedAccess := h.cookie(refreshRec, AccessCookieName)
	rotatedRefresh := h.cookie(refreshRec, RefreshCookieName)
	if rotatedAccess == nil || strings.TrimSpace(rotatedAccess.Value) == "" {
		t.Fatal("expected rotated access cookie")
	}
	if rotatedRefresh == nil || strings.TrimSpace(rotatedRefresh.Value) == "" {
		t.Fatal("expected rotated refresh cookie")
	}

	protected := h.service.RequireAuth(func(r web.Context) error {
		return r.JSON(http.StatusOK, map[string]any{"ok": true})
	})

	time.Sleep(1200 * time.Millisecond)

	staleRec := h.doJSON(http.MethodGet, "/hello", nil, protected, nil, initialCookies)
	if staleRec.Code != http.StatusOK {
		t.Fatalf("stale protected status = %d, want %d\nbody:\n%s", staleRec.Code, http.StatusOK, staleRec.Body.String())
	}
	staleAccess := h.cookie(staleRec, AccessCookieName)
	if staleAccess == nil || strings.TrimSpace(staleAccess.Value) == "" {
		t.Fatal("expected stale protected request to receive a recovered access cookie")
	}
	if staleRefresh := h.cookie(staleRec, RefreshCookieName); staleRefresh != nil {
		t.Fatalf("stale protected request set refresh cookie = %+v, want none", staleRefresh)
	}
	recoveredSession, err := h.sessionsByIDFresh(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("load recovered session: %v", err)
	}
	if recoveredSession.RefreshRotatedAt == nil {
		t.Fatal("expected refresh_rotated_at to remain set during stale recovery")
	}
	if !recoveredSession.RefreshRotatedAt.UTC().Equal(rotatedSession.RefreshRotatedAt.UTC()) {
		t.Fatalf("refresh_rotated_at = %v, want unchanged %v", recoveredSession.RefreshRotatedAt.UTC(), rotatedSession.RefreshRotatedAt.UTC())
	}

	browserCookies := []*http.Cookie{
		{Name: AccessCookieName, Value: staleAccess.Value},
		{Name: RefreshCookieName, Value: rotatedRefresh.Value},
	}

	time.Sleep(1200 * time.Millisecond)

	nextRec := h.doJSON(http.MethodGet, "/hello", nil, protected, nil, browserCookies)
	if nextRec.Code != http.StatusOK {
		t.Fatalf("next protected status = %d, want %d\nbody:\n%s", nextRec.Code, http.StatusOK, nextRec.Body.String())
	}
	nextRefresh := h.cookie(nextRec, RefreshCookieName)
	if nextRefresh == nil || strings.TrimSpace(nextRefresh.Value) == "" {
		t.Fatal("expected valid browser refresh cookie to remain usable after stale recovery")
	}
}

// TestRequireAuthUnauthorizedDoesNotClearCookiesIntegration checks require auth unauthorized does not clear cookies.
func TestRequireAuthUnauthorizedDoesNotClearCookiesIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: "alice", Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	handler := h.service.RequireAuth(func(r web.Context) error {
		return r.JSON(http.StatusOK, map[string]any{"ok": true})
	})
	rec := h.doJSON(
		http.MethodGet,
		"/hello",
		nil,
		handler,
		nil,
		[]*http.Cookie{
			{Name: AccessCookieName, Value: "invalid-access-token"},
			{Name: RefreshCookieName, Value: tokens.RefreshToken + "-stale"},
		},
	)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized-through-middleware status = %d, want %d\nbody:\n%s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}

	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == AccessCookieName || cookie.Name == RefreshCookieName {
			t.Fatalf("unexpected auth cookie mutation on middleware 401: %+v", cookie)
		}
	}
}

// TestCleanupExpiredSessionsRemovesExpiredRowsIntegration checks cleanup expired sessions removes expired rows.
func TestCleanupExpiredSessionsRemovesExpiredRowsIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	expiredSession := &AuthSession{
		ID:               "expired-session",
		UserID:           user.ID,
		RefreshTokenHash: "expired-hash",
		ExpiresAt:        time.Now().UTC().Add(-time.Hour),
	}
	if err := h.sessionsCreate(context.Background(), expiredSession); err != nil {
		t.Fatalf("save expired session: %v", err)
	}

	activeSession := &AuthSession{
		ID:               "active-session",
		UserID:           user.ID,
		RefreshTokenHash: "active-hash",
		ExpiresAt:        time.Now().UTC().Add(time.Hour),
	}
	if err := h.sessionsCreate(context.Background(), activeSession); err != nil {
		t.Fatalf("save active session: %v", err)
	}
	if _, err := h.sessionsByID(context.Background(), expiredSession.ID); err != nil {
		t.Fatalf("prime expired session cache: %v", err)
	}
	if _, err := h.sessionsByID(context.Background(), activeSession.ID); err != nil {
		t.Fatalf("prime active session cache: %v", err)
	}

	removed, err := h.service.CleanupExpiredSessions(time.Now().UTC())
	if err != nil {
		t.Fatalf("cleanup expired sessions: %v", err)
	}
	if removed != 1 {
		t.Fatalf("cleanup removed = %d, want %d", removed, 1)
	}

	if _, err := h.sessionsByID(context.Background(), expiredSession.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expired session lookup error = %v, want %v", err, sql.ErrNoRows)
	}
	if _, err := h.sessionsByID(context.Background(), activeSession.ID); err != nil {
		t.Fatalf("active session should remain, got %v", err)
	}
}

// TestUserPersistenceByIDCachesAndPreservesPasswordHashIntegration checks user persistence by idcaches and preserves password hash.
func TestUserPersistenceByIDCachesAndPreservesPasswordHashIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	cachedUser, err := h.usersByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("prime cached user: %v", err)
	}

	db := h.db
	if _, err := db.Query[User]().WhereID(user.ID).Update(context.Background(), orm.Changes(User{}.Columns().DisplayName.Set("Changed In DB"), User{}.Columns().PasswordHash.Set("db-only-hash"))); err != nil {
		t.Fatalf("update user directly: %v", err)
	}

	reloadedCached, err := h.usersByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("load cached user: %v", err)
	}
	if reloadedCached.DisplayName != cachedUser.DisplayName {
		t.Fatalf("cached user display_name = %q, want %q", reloadedCached.DisplayName, cachedUser.DisplayName)
	}
	if reloadedCached.PasswordHash != cachedUser.PasswordHash {
		t.Fatalf("cached user password_hash = %q, want original cached value", reloadedCached.PasswordHash)
	}

	reloadedFresh, err := h.usersByIDFresh(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("load fresh user: %v", err)
	}
	if reloadedFresh.DisplayName != "Changed In DB" {
		t.Fatalf("fresh user display_name = %q, want %q", reloadedFresh.DisplayName, "Changed In DB")
	}
	if reloadedFresh.PasswordHash != "db-only-hash" {
		t.Fatalf("fresh user password_hash = %q, want %q", reloadedFresh.PasswordHash, "db-only-hash")
	}
}

// TestUserPersistenceByIDProfileCachesDisplayPayloadWithoutSecurityFactsIntegration checks user persistence by idprofile caches display payload without security facts.
func TestUserPersistenceByIDProfileCachesDisplayPayloadWithoutSecurityFactsIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	cachedProfile, err := h.usersByIDProfile(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("prime cached profile user: %v", err)
	}
	if cachedProfile.PasswordHash != "" {
		t.Fatalf("cached profile password_hash = %q, want empty", cachedProfile.PasswordHash)
	}
	if cachedProfile.Active {
		t.Fatalf("cached profile active = %v, want false until explicitly hydrated", cachedProfile.Active)
	}

	db := h.db
	lockUntil := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	if _, err := db.Query[User]().WhereID(user.ID).Update(context.Background(), orm.Changes(User{}.Columns().DisplayName.Set("Changed In DB"), User{}.Columns().PasswordHash.Set("db-only-hash"), User{}.Columns().Active.Set(false), User{}.Columns().FailedLoginAttempts.Set(3), User{}.Columns().LockedUntil.Set(lockUntil.UTC()))); err != nil {
		t.Fatalf("update user directly: %v", err)
	}

	reloadedCached, err := h.usersByIDProfile(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("load cached profile user: %v", err)
	}
	if reloadedCached.DisplayName != cachedProfile.DisplayName {
		t.Fatalf("cached profile display_name = %q, want %q", reloadedCached.DisplayName, cachedProfile.DisplayName)
	}
	if reloadedCached.PasswordHash != "" {
		t.Fatalf("cached profile password_hash = %q, want empty", reloadedCached.PasswordHash)
	}
	if reloadedCached.Active {
		t.Fatalf("cached profile active = %v, want false", reloadedCached.Active)
	}
	if reloadedCached.LockedUntil != nil {
		t.Fatalf("cached profile locked_until = %v, want nil", reloadedCached.LockedUntil)
	}
	if reloadedCached.FailedLoginAttempts != 0 {
		t.Fatalf("cached profile failed_login_attempts = %d, want 0", reloadedCached.FailedLoginAttempts)
	}

	reloadedFresh, err := h.usersByIDFresh(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("load fresh user: %v", err)
	}
	if reloadedFresh.DisplayName != "Changed In DB" {
		t.Fatalf("fresh user display_name = %q, want %q", reloadedFresh.DisplayName, "Changed In DB")
	}
	if reloadedFresh.PasswordHash != "db-only-hash" {
		t.Fatalf("fresh user password_hash = %q, want %q", reloadedFresh.PasswordHash, "db-only-hash")
	}
	if reloadedFresh.Active {
		t.Fatalf("fresh user active = %v, want false", reloadedFresh.Active)
	}
	if reloadedFresh.LockedUntil == nil || !timesEqualAtStoredPrecision(reloadedFresh.LockedUntil.UTC(), lockUntil) {
		t.Fatalf("fresh user locked_until = %v, want %v", reloadedFresh.LockedUntil, lockUntil)
	}
	if reloadedFresh.FailedLoginAttempts != 3 {
		t.Fatalf("fresh user failed_login_attempts = %d, want %d", reloadedFresh.FailedLoginAttempts, 3)
	}
}

// TestUserPersistenceActiveCachesSecurityStateAndSaveRefreshesItIntegration checks user persistence active caches security state and save refreshes it.
func TestUserPersistenceActiveCachesSecurityStateAndSaveRefreshesItIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	if err := h.cache.Delete(context.Background(), cacheUserSecurityKey(user.ID)); err != nil {
		t.Fatalf("clear security cache: %v", err)
	}

	active, err := h.usersActive(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("prime active cache: %v", err)
	}
	if !active {
		t.Fatalf("active = %v, want true", active)
	}

	db := h.db
	if _, err := db.Query[User]().WhereID(user.ID).Update(context.Background(), orm.Changes(User{}.Columns().Active.Set(false))); err != nil {
		t.Fatalf("update user active directly after cold load: %v", err)
	}

	cachedAfterColdLoad, err := h.usersActive(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload cached active after cold load: %v", err)
	}
	if !cachedAfterColdLoad {
		t.Fatalf("cached active after cold load = %v, want cached true", cachedAfterColdLoad)
	}
	if _, err := db.Query[User]().WhereID(user.ID).Update(context.Background(), orm.Changes(User{}.Columns().Active.Set(false))); err != nil {
		t.Fatalf("update user active directly: %v", err)
	}

	cachedActive, err := h.usersActive(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload cached active: %v", err)
	}
	if !cachedActive {
		t.Fatalf("cached active = %v, want cached true", cachedActive)
	}

	user.Active = false
	if err := h.usersSave(context.Background(), user); err != nil {
		t.Fatalf("save user inactive: %v", err)
	}

	reloadedActive, err := h.usersActive(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload active after save: %v", err)
	}
	if reloadedActive {
		t.Fatalf("active after save = %v, want false", reloadedActive)
	}

	freshActive, err := h.usersActiveFresh(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload fresh active: %v", err)
	}
	if freshActive {
		t.Fatalf("fresh active = %v, want false", freshActive)
	}
}

// TestNativeSaveExistingRowsIntegration checks zero values and stale writes against persisted rows.
func TestNativeSaveExistingRowsIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	ctx := t.Context()
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice", Email: "alice@example.com", Password: "Secret-pass", Active: true,
	})
	user.Active = false
	if err := h.usersSave(ctx, user); err != nil {
		t.Fatal(err)
	}
	stored, err := h.db.Query[User]().ByID(ctx, user.ID)
	if err != nil || stored.Active {
		t.Fatalf("persist inactive user: active=%v, err=%v", stored.Active, err)
	}
	missing := *user
	missing.ID = -1
	if err := h.usersSave(ctx, &missing); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("save missing user: %v", err)
	}
	session := &AuthSession{ID: "removed", UserID: user.ID, RefreshTokenHash: "sample", ExpiresAt: time.Now().UTC().Add(time.Hour)}
	if err := h.sessionsSave(ctx, session); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("update missing session: %v", err)
	}
	if _, err := h.db.Query[AuthSession]().ByID(ctx, session.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unexpected session after stale update: %v", err)
	}
}

// TestUserPersistenceSaveRefreshesCachedUserIntegration checks user persistence save refreshes cached user.
func TestUserPersistenceSaveRefreshesCachedUserIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	cachedUser, err := h.usersByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("prime cached user: %v", err)
	}
	cachedUser.DisplayName = "Saved Through Service"
	cachedUser.PasswordHash = "saved-through-repo"
	if err := h.usersSave(context.Background(), cachedUser); err != nil {
		t.Fatalf("save user: %v", err)
	}

	reloadedUser, err := h.usersByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload user: %v", err)
	}
	if reloadedUser.DisplayName != "Saved Through Service" {
		t.Fatalf("reloaded user display_name = %q, want %q", reloadedUser.DisplayName, "Saved Through Service")
	}
	if reloadedUser.PasswordHash != "saved-through-repo" {
		t.Fatalf("reloaded user password_hash = %q, want %q", reloadedUser.PasswordHash, "saved-through-repo")
	}
}

// TestSessionPersistenceByIDCachesAndPreservesRefreshTokenHashIntegration checks session persistence by idcaches and preserves refresh token hash.
func TestSessionPersistenceByIDCachesAndPreservesRefreshTokenHashIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	cachedSession, err := h.sessionsByID(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("prime cached session: %v", err)
	}
	rotatedAt := time.Now().UTC().Add(time.Minute).Truncate(time.Second)

	db := h.db
	if _, err := db.Query[AuthSession]().Where("id = ?", tokens.SessionID).Update(context.Background(), orm.Changes(AuthSession{}.Columns().RefreshTokenHash.Set("db-only-refresh-hash"), AuthSession{}.Columns().RefreshRotatedAt.Set(rotatedAt.UTC()), AuthSession{}.Columns().UserAgent.Set("db-only-agent"))); err != nil {
		t.Fatalf("update session directly: %v", err)
	}

	reloadedCached, err := h.sessionsByID(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("load cached session: %v", err)
	}
	if reloadedCached.RefreshTokenHash != cachedSession.RefreshTokenHash {
		t.Fatalf("cached session refresh_token_hash = %q, want original cached value", reloadedCached.RefreshTokenHash)
	}
	if reloadedCached.UserAgent != cachedSession.UserAgent {
		t.Fatalf("cached session user_agent = %q, want %q", reloadedCached.UserAgent, cachedSession.UserAgent)
	}
	if !timesEqualPtr(reloadedCached.RefreshRotatedAt, cachedSession.RefreshRotatedAt) {
		t.Fatalf("cached session refresh_rotated_at = %v, want cached value %v", reloadedCached.RefreshRotatedAt, cachedSession.RefreshRotatedAt)
	}

	reloadedFresh, err := h.sessionsByIDFresh(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("load fresh session: %v", err)
	}
	if reloadedFresh.RefreshTokenHash != "db-only-refresh-hash" {
		t.Fatalf("fresh session refresh_token_hash = %q, want %q", reloadedFresh.RefreshTokenHash, "db-only-refresh-hash")
	}
	if reloadedFresh.UserAgent != "db-only-agent" {
		t.Fatalf("fresh session user_agent = %q, want %q", reloadedFresh.UserAgent, "db-only-agent")
	}
	if !timesEqualPtr(reloadedFresh.RefreshRotatedAt, &rotatedAt) {
		t.Fatalf("fresh session refresh_rotated_at = %v, want %v", reloadedFresh.RefreshRotatedAt, rotatedAt)
	}
}

// TestSessionPersistenceSaveRefreshesCachedSessionIntegration checks session persistence save refreshes cached session.
func TestSessionPersistenceSaveRefreshesCachedSessionIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	cachedSession, err := h.sessionsByID(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("prime cached session: %v", err)
	}
	cachedSession.UserAgent = "saved-through-repo"
	cachedSession.RefreshTokenHash = "saved-refresh-hash"
	rotatedAt := time.Now().UTC().Add(2 * time.Minute).Truncate(time.Second)
	cachedSession.RefreshRotatedAt = &rotatedAt
	if err := h.sessionsSave(context.Background(), cachedSession); err != nil {
		t.Fatalf("save session: %v", err)
	}

	reloadedSession, err := h.sessionsByID(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("reload session: %v", err)
	}
	if reloadedSession.UserAgent != "saved-through-repo" {
		t.Fatalf("reloaded session user_agent = %q, want %q", reloadedSession.UserAgent, "saved-through-repo")
	}
	if reloadedSession.RefreshTokenHash != "saved-refresh-hash" {
		t.Fatalf("reloaded session refresh_token_hash = %q, want %q", reloadedSession.RefreshTokenHash, "saved-refresh-hash")
	}
	if !timesEqualPtr(reloadedSession.RefreshRotatedAt, &rotatedAt) {
		t.Fatalf("reloaded session refresh_rotated_at = %v, want %v", reloadedSession.RefreshRotatedAt, rotatedAt)
	}
}

// TestSessionPersistenceRevokeInvalidatesCachedSessionIntegration checks session persistence revoke invalidates cached session.
func TestSessionPersistenceRevokeInvalidatesCachedSessionIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, tokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	cachedSession, err := h.sessionsByID(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("prime cached session: %v", err)
	}
	if cachedSession.RevokedAt != nil {
		t.Fatalf("cached session revoked_at = %v, want nil before revoke", cachedSession.RevokedAt)
	}

	revokedAt := time.Now().UTC()
	if err := h.sessionsRevoke(context.Background(), tokens.SessionID, revokedAt); err != nil {
		t.Fatalf("revoke session: %v", err)
	}

	reloadedSession, err := h.sessionsByID(context.Background(), tokens.SessionID)
	if err != nil {
		t.Fatalf("reload session after revoke: %v", err)
	}
	if reloadedSession.RevokedAt == nil {
		t.Fatal("expected revoked session to have revoked_at set after cache invalidation")
	}
}

// TestSessionPersistenceRevokeAllForUserInvalidatesCachedSessionsIntegration checks session persistence revoke all for user invalidates cached sessions.
func TestSessionPersistenceRevokeAllForUserInvalidatesCachedSessionsIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, firstTokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-one", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate first session: %v", err)
	}
	_, secondTokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-two", IPAddress: "127.0.0.2"})
	if err != nil {
		t.Fatalf("authenticate second session: %v", err)
	}
	if _, err := h.sessionsByID(context.Background(), firstTokens.SessionID); err != nil {
		t.Fatalf("prime first session cache: %v", err)
	}
	if _, err := h.sessionsByID(context.Background(), secondTokens.SessionID); err != nil {
		t.Fatalf("prime second session cache: %v", err)
	}

	revokedAt := time.Now().UTC()
	if err := h.sessionsRevokeAllForUser(context.Background(), user.ID, revokedAt); err != nil {
		t.Fatalf("revoke all sessions: %v", err)
	}

	reloadedFirst, err := h.sessionsByID(context.Background(), firstTokens.SessionID)
	if err != nil {
		t.Fatalf("reload first session after revoke all: %v", err)
	}
	if reloadedFirst.RevokedAt == nil {
		t.Fatal("expected first session revoked_at after cache invalidation")
	}
	reloadedSecond, err := h.sessionsByID(context.Background(), secondTokens.SessionID)
	if err != nil {
		t.Fatalf("reload second session after revoke all: %v", err)
	}
	if reloadedSecond.RevokedAt == nil {
		t.Fatal("expected second session revoked_at after cache invalidation")
	}
}

// TestSessionPersistenceRevokeAllForUserExceptInvalidatesRevokedCachedSessionsIntegration checks session persistence revoke all for user except invalidates revoked cached sessions.
func TestSessionPersistenceRevokeAllForUserExceptInvalidatesRevokedCachedSessionsIntegration(t *testing.T) {
	h := newAuthIntegrationHarness(t)
	user := h.createUser(t, authIntegrationUserInput{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "Secret-pass",
		Active:   true,
	})

	_, keepTokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-keep", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("authenticate keep session: %v", err)
	}
	_, revokeTokens, err := h.service.Authenticate(context.Background(), AuthenticateInput{Login: user.Username, Password: "Secret-pass", UserAgent: "ua-revoke", IPAddress: "127.0.0.2"})
	if err != nil {
		t.Fatalf("authenticate revoke session: %v", err)
	}
	if _, err := h.sessionsByID(context.Background(), keepTokens.SessionID); err != nil {
		t.Fatalf("prime keep session cache: %v", err)
	}
	if _, err := h.sessionsByID(context.Background(), revokeTokens.SessionID); err != nil {
		t.Fatalf("prime revoke session cache: %v", err)
	}

	revokedAt := time.Now().UTC()
	if err := h.sessionsRevokeAllForUserExcept(context.Background(), user.ID, keepTokens.SessionID, revokedAt); err != nil {
		t.Fatalf("revoke all sessions except keep: %v", err)
	}

	keptSession, err := h.sessionsByID(context.Background(), keepTokens.SessionID)
	if err != nil {
		t.Fatalf("reload kept session: %v", err)
	}
	if keptSession.RevokedAt != nil {
		t.Fatalf("kept session revoked_at = %v, want nil", keptSession.RevokedAt)
	}
	revokedSession, err := h.sessionsByID(context.Background(), revokeTokens.SessionID)
	if err != nil {
		t.Fatalf("reload revoked session: %v", err)
	}
	if revokedSession.RevokedAt == nil {
		t.Fatal("expected revoked session revoked_at after cache invalidation")
	}
}

type authIntegrationHarness struct {
	*Service
	delivery   Delivery
	service    *Service
	controller *Controller
}

type authIntegrationUserInput struct {
	Username        string
	Email           string
	DisplayName     string
	AvatarURL       string
	Password        string
	Active          bool
	EmailVerifiedAt *time.Time
	Timezone        string
	Locale          string
}

// testService uses an isolated database even if a production DSN is configured.
func testService(t testing.TB, migrate bool) *Service {
	svc, _ := fixtureService(t, migrate, orm.Hooks{})
	return svc
}

// fixtureService exposes the isolated pool for outage tests and query measurements.
func fixtureService(t testing.TB, migrate bool, hooks orm.Hooks) (*Service, *sql.DB) {
	t.Helper()
	t.Setenv("APP_ENV", "local")
	t.Setenv("AUTH_COOKIE_SECURE", "false")
	t.Setenv("API_JWT_SECRET_KEY", rand.Text())
	t.Setenv("APP_URL", "https://app.example")
	pool, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "auth.db")+"?_pragma=busy_timeout(10000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	if migrate {
		if _, err := pool.Exec(schema); err != nil {
			t.Fatal(err)
		}
	}
	db := orm.Open(pool, orm.Config{Dialect: orm.SQLite, Hooks: hooks})
	return NewService(db, cache.NewMemory(), NewOAuthProviders(), NewLogDelivery(silentLogger{}), silentLogger{}, Options{Dialect: orm.SQLite}), pool
}

// newAuthIntegrationHarness exercises controller and service calls against one database.
func newAuthIntegrationHarness(t *testing.T) authIntegrationHarness {
	t.Helper()
	service := testService(t, true)
	return authIntegrationHarness{Service: service, service: service, controller: NewController(service), delivery: service.delivery}
}

// TestAuthIntegrationSQLiteIsolation checks that the configured database stays untouched.
func TestAuthIntegrationSQLiteIsolation(t *testing.T) {
	configured := filepath.Join(t.TempDir(), "configured.db")
	t.Setenv("DB_DATABASE", configured)
	t.Setenv("DB_DSN", configured)
	testService(t, true)
	if _, err := os.Stat(configured); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("opened configured database")
	}
}

// timesEqualAtStoredPrecision supports times equal at stored precision in the account workflow.
func timesEqualAtStoredPrecision(stored, expected time.Time) bool {
	stored = stored.UTC()
	expected = expected.UTC()
	switch {
	case stored.Nanosecond() == 0:
		return stored.Equal(expected.Truncate(time.Second))
	case stored.Nanosecond()%1_000 == 0:
		return stored.Equal(expected.Truncate(time.Microsecond))
	case stored.Nanosecond()%1_000_000 == 0:
		return stored.Equal(expected.Truncate(time.Millisecond))
	default:
		return stored.Equal(expected)
	}
}

// timeAtOrAfterStoredPrecision supports time at or after stored precision in the account workflow.
func timeAtOrAfterStoredPrecision(stored, lowerBound time.Time) bool {
	stored = stored.UTC()
	lowerBound = lowerBound.UTC()
	switch {
	case stored.Nanosecond() == 0:
		return !stored.Before(lowerBound.Truncate(time.Second))
	case stored.Nanosecond()%1_000 == 0:
		return !stored.Before(lowerBound.Truncate(time.Microsecond))
	case stored.Nanosecond()%1_000_000 == 0:
		return !stored.Before(lowerBound.Truncate(time.Millisecond))
	default:
		return !stored.Before(lowerBound)
	}
}

// timesEqualPtr supports times equal ptr in the account workflow.
func timesEqualPtr(stored, expected *time.Time) bool {
	if stored == nil || expected == nil {
		return stored == nil && expected == nil
	}
	return timesEqualAtStoredPrecision(stored.UTC(), expected.UTC())
}

// createUser supports create user in the account workflow.
func (h authIntegrationHarness) createUser(t testing.TB, input authIntegrationUserInput) *User {
	t.Helper()

	hash, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	user := &User{
		Username:        input.Username,
		Email:           input.Email,
		DisplayName:     input.DisplayName,
		AvatarURL:       input.AvatarURL,
		PasswordHash:    string(hash),
		Active:          input.Active,
		EmailVerifiedAt: input.EmailVerifiedAt,
		Timezone:        input.Timezone,
		Locale:          input.Locale,
	}
	if user.DisplayName == "" {
		user.DisplayName = input.Username
	}
	if err := h.usersCreate(context.Background(), user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	return user
}

// newContext supports new context in the account workflow.
func (h authIntegrationHarness) newContext(method, path string, body any, cookies []*http.Cookie, params map[string]string) (*webtest.Context, *httptest.ResponseRecorder) {
	var payload []byte
	if body != nil {
		payload, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	return webtest.NewContext(req, rec, path, webtest.PathParams(params)), rec
}

// doJSON supports do json in the account workflow.
func (h authIntegrationHarness) doJSON(method, path string, body any, handler web.Handler, params map[string]string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	ctx, rec := h.newContext(method, path, body, cookies, params)
	if err := handler(ctx); err != nil {
		rec.Code = http.StatusInternalServerError
		_, _ = rec.WriteString(err.Error())
	}
	return rec
}

// decodeJSON supports decode json in the account workflow.
func (h authIntegrationHarness) decodeJSON(rec *httptest.ResponseRecorder) map[string]any {
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out
}

// assertClearedCookie supports assert cleared cookie in the account workflow.
func assertClearedCookie(t *testing.T, cookie *http.Cookie, name string) {
	t.Helper()
	if cookie == nil {
		t.Fatalf("expected cleared %s cookie", name)
	}
	if cookie.Value != "" {
		t.Fatalf("cleared %s cookie value = %q, want empty", name, cookie.Value)
	}
	if cookie.MaxAge >= 0 {
		t.Fatalf("cleared %s cookie MaxAge = %d, want negative", name, cookie.MaxAge)
	}
}

// ptrTime supports ptr time in the account workflow.
func ptrTime(v time.Time) *time.Time {
	return &v
}

// cookie supports cookie in the account workflow.
func (h authIntegrationHarness) cookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

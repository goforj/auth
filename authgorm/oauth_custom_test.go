package authgorm_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/oauth"
	"gorm.io/gorm"
)

// customOAuthAccounts binds provider admission to a renamed account schema and typed organization data.
type customOAuthAccounts struct {
	tx             *gorm.DB
	organizationID int64
	admissionError error
}

// Lock uses the same custom account write reservation as the Project's login and recovery bindings.
func (accounts customOAuthAccounts) Lock(ctx context.Context, id int64) (authgorm.OAuthAccount, error) {
	if err := accounts.tx.WithContext(ctx).Table("members").Where("account_id = ?", id).UpdateColumn("account_id", gorm.Expr("account_id")).Error; err != nil {
		return authgorm.OAuthAccount{}, err
	}
	var row authgorm.OAuthAccount
	err := accounts.tx.WithContext(ctx).Table("members").Select("account_id AS id, handle AS username, recovery_address AS email, enabled AS active, has_local AS has_local_password").Where("account_id = ?", id).Take(&row).Error
	return row, err
}

// ByEmail detects account collisions without depending on a users table or account Go model.
func (accounts customOAuthAccounts) ByEmail(ctx context.Context, email string) (authgorm.OAuthAccount, error) {
	var row authgorm.OAuthAccount
	err := accounts.tx.WithContext(ctx).Table("members").Select("account_id AS id, handle AS username, recovery_address AS email, enabled AS active, has_local AS has_local_password").Where("recovery_address = ?", email).Take(&row).Error
	return row, err
}

// Create couples the required organization field and membership writes to provider-account admission.
func (accounts customOAuthAccounts) Create(ctx context.Context, identity oauth.Identity, now time.Time) (authgorm.OAuthAccount, error) {
	if err := accounts.tx.WithContext(ctx).Table("members").Create(map[string]any{"handle": identity.Username, "recovery_address": identity.Email, "enabled": true, "organization_id": accounts.organizationID}).Error; err != nil {
		return authgorm.OAuthAccount{}, err
	}
	row, err := accounts.ByEmail(ctx, identity.Email)
	if err != nil {
		return authgorm.OAuthAccount{}, err
	}
	if err := accounts.tx.WithContext(ctx).Exec("INSERT INTO memberships(member_id,organization_id) VALUES(?,?)", row.ID, accounts.organizationID).Error; err != nil {
		return authgorm.OAuthAccount{}, err
	}
	// Invitation or organization policy failures roll back every participating write.
	if accounts.admissionError != nil {
		return authgorm.OAuthAccount{}, accounts.admissionError
	}
	return row, nil
}

// RecordLogin updates only custom authentication activity without replacing organization data.
func (accounts customOAuthAccounts) RecordLogin(ctx context.Context, id int64, now time.Time) error {
	return accounts.tx.WithContext(ctx).Table("members").Where("account_id = ?", id).Update("login_at", now).Error
}

// VerifyEmail updates the exact current custom recovery address inside the account transaction.
func (accounts customOAuthAccounts) VerifyEmail(ctx context.Context, id int64, email string, now time.Time) error {
	return accounts.tx.WithContext(ctx).Table("members").Where("account_id = ? AND recovery_address = ?", id, email).Update("verified_at", now).Error
}

// TestOAuthCustomProvisioningCommitsDomainAdmissionAndIdentityTogether exercises real custom-account transactions.
func TestOAuthCustomProvisioningCommitsDomainAdmissionAndIdentityTogether(t *testing.T) {
	for _, failure := range []string{"none", "admission", "identity", "session"} {
		t.Run(failure, func(t *testing.T) {
			db := openGrantDB(t, filepath.Join(t.TempDir(), "custom.db"))
			seedOAuthTables(t, db, true)
			migrateOAuth(t, db)
			if err := db.Exec("CREATE TABLE memberships(member_id INTEGER NOT NULL REFERENCES members(account_id), organization_id INTEGER NOT NULL)").Error; err != nil {
				t.Fatal(err)
			}
			target := errors.New("custom admission or persistence failure")
			admissionError := error(nil)
			if failure == "admission" {
				admissionError = target
			}
			bind := func(tx *gorm.DB) authgorm.OAuthAccounts {
				return customOAuthAccounts{tx: tx, organizationID: 42, admissionError: admissionError}
			}
			flows, err := authgorm.NewOAuth(func() (*gorm.DB, error) { return db, nil }, bind, oauthOptions())
			if err != nil {
				t.Fatal(err)
			}
			provider := &offlineOAuthProvider{identity: oauth.Identity{Provider: "offline", Subject: "member-subject", Username: "member", Email: "member@example.com", EmailVerified: true}}
			start := startOAuth(t, flows, provider, nil)
			if failure == "identity" || failure == "session" {
				if err := db.Callback().Create().Before("gorm:create").Register("test:custom_oauth_failure", func(tx *gorm.DB) {
					if failure == "identity" && tx.Statement.Table == "auth_identities" || failure == "session" && tx.Statement.Table == "auth_sessions" {
						tx.AddError(target)
					}
				}); err != nil {
					t.Fatal(err)
				}
				defer db.Callback().Create().Remove("test:custom_oauth_failure")
			}
			result, err := flows.Complete(nil, provider, completeOAuthInput(start))
			if failure != "none" {
				if !errors.Is(err, target) {
					t.Fatalf("custom failure lost: %v", err)
				}
				for _, table := range []string{"members", "memberships", "auth_identities", "auth_sessions"} {
					if oauthCount(t, db, table) != 0 {
						t.Fatalf("failed custom provisioning left %s writes", table)
					}
				}
				return
			}
			if err != nil || result.AccountID <= 0 || result.Login.Username != "member" {
				t.Fatalf("custom provisioning: %v", err)
			}
			var row struct {
				OrganizationID      int64
				VerifiedAt, LoginAt *time.Time
			}
			if err := db.Table("members").Where("account_id = ?", result.AccountID).Take(&row).Error; err != nil {
				t.Fatal(err)
			}
			if row.OrganizationID != 42 || row.VerifiedAt == nil || row.LoginAt == nil || oauthCount(t, db, "memberships") != 1 {
				t.Fatal("custom account lost domain admission or auth updates")
			}
			principal := auth.Principal{AccountID: result.AccountID, SessionID: result.Login.Refresh.SessionID()}
			if rows, err := flows.Identities(nil, principal); err != nil || len(rows) != 1 {
				t.Fatalf("custom identity list: %v", err)
			}
			if err := flows.Unlink(nil, principal, "offline", "member-subject"); !errors.Is(err, authgorm.ErrOAuthLastAuthMethod) {
				t.Fatalf("custom last method removed: %v", err)
			}
		})
	}
}

// faultOAuthAccounts preserves the real stock transaction while overriding one operation's result.
type faultOAuthAccounts struct {
	authgorm.OAuthAccounts
	mode   string
	target error
}

// Lock exposes authoritative account binding failures without replacing storage transactions with mocks.
func (accounts faultOAuthAccounts) Lock(ctx context.Context, id int64) (authgorm.OAuthAccount, error) {
	if accounts.mode == "lock-error" {
		return authgorm.OAuthAccount{}, accounts.target
	}
	if accounts.mode == "missing-lock" {
		return authgorm.OAuthAccount{}, auth.ErrAccountNotFound
	}
	row, err := accounts.OAuthAccounts.Lock(ctx, id)
	if accounts.mode == "wrong-lock-owner" {
		row.ID++
	}
	return row, err
}

// ByEmail lets tests distinguish real missing accounts from operational lookup failures.
func (accounts faultOAuthAccounts) ByEmail(ctx context.Context, email string) (authgorm.OAuthAccount, error) {
	if accounts.mode == "email-error" {
		return authgorm.OAuthAccount{}, accounts.target
	}
	return accounts.OAuthAccounts.ByEmail(ctx, email)
}

// Create verifies invalid account IDs and inactive admission results cannot publish a session.
func (accounts faultOAuthAccounts) Create(ctx context.Context, identity oauth.Identity, now time.Time) (authgorm.OAuthAccount, error) {
	if accounts.mode == "invalid-created-id" {
		return authgorm.OAuthAccount{}, nil
	}
	return accounts.OAuthAccounts.Create(ctx, identity, now)
}

// RecordLogin exposes ancillary-write rollback before session publication.
func (accounts faultOAuthAccounts) RecordLogin(ctx context.Context, id int64, now time.Time) error {
	if accounts.mode == "login-error" {
		return accounts.target
	}
	return accounts.OAuthAccounts.RecordLogin(ctx, id, now)
}

// VerifyEmail exposes verification rollback before identity linkage or session publication.
func (accounts faultOAuthAccounts) VerifyEmail(ctx context.Context, id int64, email string, now time.Time) error {
	if accounts.mode == "verify-error" {
		return accounts.target
	}
	return accounts.OAuthAccounts.VerifyEmail(ctx, id, email, now)
}

// TestOAuthAccountBindingFailuresRemainOperational ensures infrastructure errors do not become missing-account admission.
func TestOAuthAccountBindingFailuresRemainOperational(t *testing.T) {
	for _, mode := range []string{"email-error", "lock-error", "verify-error", "login-error", "invalid-created-id", "wrong-lock-owner"} {
		t.Run(mode, func(t *testing.T) {
			db, _, provider := newOAuthFixture(t)
			target := errors.New("account infrastructure unavailable")
			bind := func(tx *gorm.DB) authgorm.OAuthAccounts {
				return faultOAuthAccounts{OAuthAccounts: authgorm.DefaultOAuthAccounts(tx), mode: mode, target: target}
			}
			flows, err := authgorm.NewOAuth(func() (*gorm.DB, error) { return db, nil }, bind, oauthOptions())
			if err != nil {
				t.Fatal(err)
			}
			_, err = flows.Complete(nil, provider, completeOAuthInput(startOAuth(t, flows, provider, nil)))
			expected := target
			if mode == "invalid-created-id" || mode == "wrong-lock-owner" {
				expected = authgorm.ErrInvalidAccountID
			}
			if !errors.Is(err, expected) {
				t.Fatalf("account binding failure: %v", err)
			}
			for _, table := range []string{"users", "auth_identities", "auth_sessions"} {
				if oauthCount(t, db, table) != 0 {
					t.Fatalf("binding failure committed %s", table)
				}
			}
		})
	}
}

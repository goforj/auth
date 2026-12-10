package members

import (
	"context"
	"errors"
	"strings"
	"time"

	"example.com/custommembers/internal/auth"
	authcore "github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/oauth"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// BindAccounts uses the existing members schema through the same App binding as stock users.
func BindAccounts(open func() (*gorm.DB, error)) auth.AccountBindings {
	return auth.AccountBindings{Open: open, Local: func(tx *gorm.DB) authgorm.LocalAccounts { return localAccounts{tx} }, Grants: func(tx *gorm.DB) authgorm.GrantAccounts { return grantAccounts{tx} }, OAuth: func(tx *gorm.DB) authgorm.OAuthAccounts { return providerAccounts{tx} }, Views: views{open}, Create: createOperator, AllowSignup: false}
}

// createOperator makes the operator's organization choice explicit without enabling public signup.
func createOperator(ctx context.Context, tx *gorm.DB, account authcore.NewAccount) (int64, error) {
	return createMember(ctx, tx, 7, account)
}

// createMember inserts the required organization inside the enrollment transaction.
func createMember(ctx context.Context, tx *gorm.DB, organizationID int64, account authcore.NewAccount) (int64, error) {
	row := Member{Handle: account.Username, Address: account.Email, Name: account.DisplayName, Secret: account.PasswordHash, Enabled: account.Active, OrganizationID: organizationID}
	if err := tx.WithContext(ctx).Create(&row).Error; err != nil {
		return 0, err
	}
	return row.ID, nil
}

// localAccounts retains the exact handle supplied for one account operation.
type localAccounts struct{ tx *gorm.DB }

// ByLogin maps independently named Project columns to an auth-only credential snapshot.
func (a localAccounts) ByLogin(ctx context.Context, login string) (authcore.Credential, error) {
	var row Member
	err := a.tx.WithContext(ctx).Where("LOWER(handle) = ? OR LOWER(address) = ?", login, login).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return authcore.Credential{}, authcore.ErrAccountNotFound
	}
	return authcore.Credential{ID: row.ID, Username: row.Handle, PasswordHash: row.Secret, Active: row.Enabled, FailedLoginAttempts: row.Failures, LockedUntil: row.BlockedUntil}, err
}

// RecordFailure serializes account-wide failures independently of the login/IP tracker.
func (a localAccounts) RecordFailure(ctx context.Context, id int64, policy authcore.LoginPolicy, now time.Time) (bool, error) {
	q := a.tx.WithContext(ctx).Model(&Member{}).Where("id = ? AND enabled = ? AND (blocked_until IS NULL OR blocked_until <= ?)", id, true, now)
	if err := q.Updates(map[string]any{"failures": gorm.Expr("failures + 1"), "updated_at": now}).Error; err != nil {
		return false, err
	}
	var row Member
	if err := a.tx.WithContext(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).First(&row, id).Error; err != nil {
		return false, err
	}
	if row.BlockedUntil != nil && row.BlockedUntil.After(now) {
		return true, nil
	}
	if row.Failures >= policy.LockoutAttempts {
		return true, q.Updates(map[string]any{"failures": 0, "blocked_until": now.Add(policy.LockoutDuration), "updated_at": now}).Error
	}
	return false, nil
}

// CompleteLogin guards the observed credential and eligibility in the session-issuing transaction.
func (a localAccounts) CompleteLogin(ctx context.Context, observed authcore.Credential, now time.Time) (bool, error) {
	result := a.tx.WithContext(ctx).Model(&Member{}).Where("id = ? AND secret = ? AND enabled = ? AND (blocked_until IS NULL OR blocked_until <= ?)", observed.ID, observed.PasswordHash, true, now).Updates(map[string]any{"failures": 0, "blocked_until": nil, "signed_in_at": now, "seen_at": now, "updated_at": now})
	return result.RowsAffected == 1, result.Error
}

// grantAccounts keeps recovery operations on the same Project row lock used by local authentication.
type grantAccounts struct{ tx *gorm.DB }

// ByLogin preserves recovery lookup against the Project's handle and address.
func (a grantAccounts) ByLogin(ctx context.Context, login string) (authgorm.GrantAccount, error) {
	var row Member
	err := a.tx.WithContext(ctx).Where("LOWER(handle) = ? OR LOWER(address) = ?", login, login).Take(&row).Error
	return grantView(row), err
}

// Lock reserves the account write before reading any recovery state.
func (a grantAccounts) Lock(ctx context.Context, id int64) (authgorm.GrantAccount, error) {
	if err := a.tx.WithContext(ctx).Model(&Member{}).Where("id = ?", id).UpdateColumn("id", gorm.Expr("id")).Error; err != nil {
		return authgorm.GrantAccount{}, err
	}
	var row Member
	err := a.tx.WithContext(ctx).First(&row, id).Error
	return grantView(row), err
}

// grantView keeps the domain model and its organization out of recovery storage objects.
func grantView(row Member) authgorm.GrantAccount {
	return authgorm.GrantAccount{ID: row.ID, Email: row.Address, PasswordHash: row.Secret, Active: row.Enabled, EmailVerifiedAt: row.VerifiedAt}
}

// SetPassword changes only credential, lockout, and auth activity columns.
func (a grantAccounts) SetPassword(ctx context.Context, id int64, hash string, now time.Time) error {
	return a.tx.WithContext(ctx).Model(&Member{}).Where("id = ?", id).Updates(map[string]any{"secret": hash, "failures": 0, "blocked_until": nil, "seen_at": now, "updated_at": now}).Error
}

// SetEmail changes the recovery address and clears its verification in the caller's transaction.
func (a grantAccounts) SetEmail(ctx context.Context, id int64, email string, now time.Time) error {
	return a.tx.WithContext(ctx).Model(&Member{}).Where("id = ?", id).Updates(map[string]any{"address": email, "verified_at": nil, "updated_at": now}).Error
}

// VerifyEmail verifies only the address bound to the claimed grant.
func (a grantAccounts) VerifyEmail(ctx context.Context, id int64, email string, now time.Time) error {
	return a.tx.WithContext(ctx).Model(&Member{}).Where("id = ? AND address = ?", id, email).Updates(map[string]any{"verified_at": now, "updated_at": now}).Error
}

// providerAccounts maps explicit provider links to existing Project members.
type providerAccounts struct{ tx *gorm.DB }

// Lock serializes provider changes with the member's password and eligibility changes.
func (a providerAccounts) Lock(ctx context.Context, id int64) (authgorm.OAuthAccount, error) {
	if err := a.tx.WithContext(ctx).Model(&Member{}).Where("id = ?", id).UpdateColumn("id", gorm.Expr("id")).Error; err != nil {
		return authgorm.OAuthAccount{}, err
	}
	var row Member
	err := a.tx.WithContext(ctx).First(&row, id).Error
	return providerView(row), err
}

// ByEmail requires explicit linking when a provider address matches an existing member.
func (a providerAccounts) ByEmail(ctx context.Context, email string) (authgorm.OAuthAccount, error) {
	var row Member
	err := a.tx.WithContext(ctx).Where("LOWER(address) = ?", strings.ToLower(email)).Take(&row).Error
	return providerView(row), err
}

// Create denies provider provisioning because membership requires the separate invitation operation.
func (a providerAccounts) Create(context.Context, oauth.Identity, time.Time) (authgorm.OAuthAccount, error) {
	return authgorm.OAuthAccount{}, errors.New("members require an invitation")
}

// RecordLogin updates provider activity without saving domain state from a previous read.
func (a providerAccounts) RecordLogin(ctx context.Context, id int64, now time.Time) error {
	return a.tx.WithContext(ctx).Model(&Member{}).Where("id = ?", id).Updates(map[string]any{"signed_in_at": now, "seen_at": now, "updated_at": now}).Error
}

// VerifyEmail accepts the provider assertion only for the member's current address.
func (a providerAccounts) VerifyEmail(ctx context.Context, id int64, email string, now time.Time) error {
	return a.tx.WithContext(ctx).Model(&Member{}).Where("id = ? AND LOWER(address) = ? AND verified_at IS NULL", id, strings.ToLower(email)).Updates(map[string]any{"verified_at": now, "updated_at": now}).Error
}

// providerView exposes local sign-in availability without returning the credential itself.
func providerView(row Member) authgorm.OAuthAccount {
	_, err := bcrypt.Cost([]byte(row.Secret))
	return authgorm.OAuthAccount{ID: row.ID, Username: row.Handle, Email: row.Address, Active: row.Enabled, HasLocalPassword: err == nil}
}

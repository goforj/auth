package authgorm

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/goforj/auth/oauth"
	"gorm.io/gorm"
)

// OAuthAccount is the authoritative account state used for provider sign-in and linking.
// HasLocalPassword must exclude placeholder or deliberately unusable provider-account hashes.
type OAuthAccount struct {
	ID               int64
	Username         string
	Email            string
	Active           bool
	HasLocalPassword bool
}

// OAuthAccounts binds provider account operations to a Project's account schema.
// Every method must use the supplied transaction. Lock must acquire the same account write
// lock as local login and recovery. Create must atomically write required Project fields and
// admission records using that transaction, returning only a persisted account ID.
// Provider calls, delivery, and other external effects belong outside these methods.
type OAuthAccounts interface {
	// Lock reserves the account write and reads current eligibility and local sign-in availability.
	Lock(context.Context, int64) (OAuthAccount, error)
	// ByEmail reports an address collision without establishing ownership of that account.
	ByEmail(context.Context, string) (OAuthAccount, error)
	// Create participates in the caller's transaction, including Project-owned admission writes.
	Create(context.Context, oauth.Identity, time.Time) (OAuthAccount, error)
	// RecordLogin updates authentication activity without replacing Project profile fields.
	RecordLogin(context.Context, int64, time.Time) error
	// VerifyEmail conditionally marks only the exact current account address verified.
	VerifyEmail(context.Context, int64, string, time.Time) error
}

// DefaultOAuthAccounts binds provider account writes to the stock users schema.
func DefaultOAuthAccounts(tx *gorm.DB) OAuthAccounts { return stockOAuthAccounts{tx: tx} }

// stockOAuthAccounts limits reads and writes to auth fields and preserves domain data.
type stockOAuthAccounts struct{ tx *gorm.DB }

// oauthAccountRecord reads only account eligibility and local sign-in availability.
type oauthAccountRecord struct {
	ID                            int64
	Username, Email, PasswordHash string
	Active                        bool
}

// account hides credential material while preserving legacy provider-only account behavior.
func (row oauthAccountRecord) account() OAuthAccount {
	// The legacy generated provider account hash is a timing placeholder, not a sign-in method.
	return OAuthAccount{ID: row.ID, Username: row.Username, Email: row.Email, Active: row.Active, HasLocalPassword: hasLocalPassword(row.PasswordHash)}
}

// Lock reserves the account write before reading, including on SQLite.
func (accounts stockOAuthAccounts) Lock(ctx context.Context, id int64) (OAuthAccount, error) {
	if err := accounts.tx.WithContext(ctx).Table("users").Where("id = ?", id).UpdateColumn("id", gorm.Expr("id")).Error; err != nil {
		return OAuthAccount{}, err
	}
	var row oauthAccountRecord
	err := accounts.tx.WithContext(ctx).Table("users").Select("id, username, email, password_hash, active").Where("id = ?", id).Take(&row).Error
	return row.account(), err
}

// ByEmail detects collisions without treating a shared address as proof of account ownership.
func (accounts stockOAuthAccounts) ByEmail(ctx context.Context, email string) (OAuthAccount, error) {
	var row oauthAccountRecord
	err := accounts.tx.WithContext(ctx).Table("users").Select("id, username, email, password_hash, active").Where("LOWER(email) = ?", strings.ToLower(strings.TrimSpace(email))).Take(&row).Error
	return row.account(), err
}

// Create gives stock provider-only accounts an unusable local credential and stable unique fallback fields.
func (accounts stockOAuthAccounts) Create(ctx context.Context, identity oauth.Identity, now time.Time) (OAuthAccount, error) {
	base := providerUsername(identity)
	username := base
	var count int64
	for attempt := 0; attempt < 1000; attempt++ {
		if err := accounts.tx.WithContext(ctx).Table("users").Where("LOWER(username) = ? OR LOWER(email) = ?", strings.ToLower(username), strings.ToLower(username)).Count(&count).Error; err != nil {
			return OAuthAccount{}, err
		}
		if count == 0 {
			break
		}
		if attempt == 0 {
			username = base + "_" + normalizeOAuthUsername(identity.Provider)
		} else {
			username = base + "_" + strconv.Itoa(attempt+1)
		}
	}
	if count != 0 {
		return OAuthAccount{}, errors.New("oauth username unavailable")
	}
	email := identity.Email
	if email == "" {
		fallback := providerFallbackEmail(identity)
		local, domain, _ := strings.Cut(fallback, "@")
		email = fallback
		for attempt := 0; attempt < 1000; attempt++ {
			if err := accounts.tx.WithContext(ctx).Table("users").Where("LOWER(email) = ?", strings.ToLower(email)).Count(&count).Error; err != nil {
				return OAuthAccount{}, err
			}
			if count == 0 {
				break
			}
			email = local + "_" + strconv.Itoa(attempt+1) + "@" + domain
		}
		if count != 0 {
			return OAuthAccount{}, errors.New("oauth fallback email unavailable")
		}
	}
	values := map[string]any{"username": username, "email": email, "display_name": firstOAuthValue(identity.DisplayName, identity.Username, username), "avatar_url": strings.TrimSpace(identity.AvatarURL), "password_hash": "", "active": true, "created_at": now, "updated_at": now}
	if identity.EmailVerified && identity.Email != "" {
		values["email_verified_at"] = now
	}
	if err := accounts.tx.WithContext(ctx).Table("users").Create(values).Error; err != nil {
		return OAuthAccount{}, err
	}
	var row oauthAccountRecord
	if err := accounts.tx.WithContext(ctx).Table("users").Select("id, username, email, active").Where("username = ?", username).Take(&row).Error; err != nil {
		return OAuthAccount{}, err
	}
	return row.account(), nil
}

// RecordLogin updates auth activity without overwriting Project-owned profile fields.
func (accounts stockOAuthAccounts) RecordLogin(ctx context.Context, id int64, now time.Time) error {
	return accounts.tx.WithContext(ctx).Table("users").Where("id = ?", id).Updates(map[string]any{"last_login_at": now, "last_seen_at": now, "updated_at": now}).Error
}

// VerifyEmail accepts only an explicit provider assertion for the account's exact current address.
func (accounts stockOAuthAccounts) VerifyEmail(ctx context.Context, id int64, email string, now time.Time) error {
	return accounts.tx.WithContext(ctx).Table("users").Where("id = ? AND LOWER(email) = ? AND email_verified_at IS NULL", id, strings.ToLower(strings.TrimSpace(email))).Updates(map[string]any{"email_verified_at": now, "updated_at": now}).Error
}

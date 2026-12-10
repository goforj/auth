package members

import (
	"context"
	"strings"
	"time"

	"example.com/custommembers/internal/auth"
	"gorm.io/gorm"
)

// views keeps the existing domain model independent of the compatibility profile returned by auth handlers.
type views struct{ open func() (*gorm.DB, error) }

// read projects a trusted or public member query into the established compatibility view.
func (v views) read(ctx context.Context, where string, args []any, public bool) (*auth.User, error) {
	db, err := v.open()
	if err != nil {
		return nil, err
	}
	columns := "id, handle AS username, address AS email, name AS display_name, enabled AS active, verified_at AS email_verified_at, signed_in_at AS last_login_at, seen_at AS last_seen_at, created_at, updated_at"
	if !public {
		columns += ", secret AS password_hash, failures AS failed_login_attempts, blocked_until AS locked_until"
	}
	var user auth.User
	if err := db.WithContext(ctx).Table("members").Select(columns).Where(where, args...).Take(&user).Error; err != nil {
		return nil, err
	}
	return &user, nil
}

// User loads the trusted view used by operator commands and post-commit delivery.
func (v views) User(ctx context.Context, id int64) (*auth.User, error) {
	return v.read(ctx, "id = ?", []any{id}, false)
}

// Profile reads current eligibility without selecting credential material or organization data.
func (v views) Profile(ctx context.Context, id int64) (*auth.User, error) {
	return v.read(ctx, "id = ?", []any{id}, true)
}

// ByLogin resolves the Project's account handle or recovery address.
func (v views) ByLogin(ctx context.Context, login string) (*auth.User, error) {
	login = strings.ToLower(strings.TrimSpace(login))
	return v.read(ctx, "LOWER(handle) = ? OR LOWER(address) = ?", []any{login, login}, false)
}

// ByEmail scopes address collision checks to recovery addresses.
func (v views) ByEmail(ctx context.Context, email string) (*auth.User, error) {
	return v.read(ctx, "LOWER(address) = ?", []any{strings.ToLower(strings.TrimSpace(email))}, false)
}

// UpdateProfile participates in the module's address-change transaction while preserving organization membership.
func (v views) UpdateProfile(ctx context.Context, tx *gorm.DB, id int64, name string, now time.Time) error {
	return tx.WithContext(ctx).Model(&Member{}).Where("id = ?", id).Updates(map[string]any{"name": name, "seen_at": now, "updated_at": now}).Error
}

// Touch persists activity in the member's actual table.
func (v views) Touch(ctx context.Context, id int64, now time.Time) error {
	db, err := v.open()
	if err != nil {
		return err
	}
	return db.WithContext(ctx).Model(&Member{}).Where("id = ?", id).Updates(map[string]any{"seen_at": now, "updated_at": now}).Error
}

package authgorm

import (
	"context"
	"time"

	"gorm.io/gorm"
)

// BrowserProfile is the stock credential-free projection for standalone browser consumers.
// Projects can return their own typed profile through BrowserAccounts instead.
type BrowserProfile struct {
	ID          int64
	Username    string
	Email       string
	DisplayName string
	Active      bool
	LastSeenAt  *time.Time
}

// DefaultBrowserAccounts reads current stock account eligibility without loading password material.
func DefaultBrowserAccounts(db *gorm.DB) BrowserAccounts[BrowserProfile] {
	return stockBrowserAccounts{db}
}

// stockBrowserAccounts preserves application-owned profile fields through targeted activity updates.
type stockBrowserAccounts struct{ db *gorm.DB }

// Profile reads eligibility and the safe public view together from the authoritative database.
func (accounts stockBrowserAccounts) Profile(ctx context.Context, id int64) (BrowserAccount[BrowserProfile], error) {
	var row BrowserProfile
	err := accounts.db.WithContext(ctx).Table("users").Select("id, username, email, display_name, active, last_seen_at").Where("id = ?", id).Take(&row).Error
	return BrowserAccount[BrowserProfile]{ID: row.ID, Username: row.Username, Active: row.Active, LastSeenAt: row.LastSeenAt, Profile: row}, err
}

// Touch updates only auth activity and never saves a Project profile snapshot.
func (accounts stockBrowserAccounts) Touch(ctx context.Context, id int64, now time.Time) error {
	return accounts.db.WithContext(ctx).Table("users").Where("id = ?", id).Updates(map[string]any{"last_seen_at": now, "updated_at": now}).Error
}

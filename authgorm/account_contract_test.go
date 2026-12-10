package authgorm_test

import (
	"context"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/authgorm/accounttest"
	"gorm.io/gorm"
)

// TestStockAccountContract proves the exported helper against real stock account operations.
func TestStockAccountContract(t *testing.T) { accounttest.Check(t, stockAccountContract) }

// stockAccountContract owns its schema and Project-field assertions independently of the reusable helper.
func stockAccountContract(t *testing.T, seed accounttest.Seed) accounttest.Fixture {
	t.Helper()
	db, _ := newGrantFixture(t)
	for _, statement := range []string{
		"ALTER TABLE users ADD COLUMN last_login_at DATETIME NULL",
		"ALTER TABLE users ADD COLUMN created_at DATETIME NULL",
		"ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT ''",
		"ALTER TABLE users ADD COLUMN avatar_url TEXT NOT NULL DEFAULT ''",
	} {
		if err := db.Exec(statement).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Table("users").Where("id = 1").Updates(map[string]any{"active": seed.Active, "failed_login_attempts": seed.Failures, "locked_until": seed.LockedUntil}).Error; err != nil {
		t.Fatal(err)
	}
	return accounttest.Fixture{
		DB: db, ID: 1, Login: "alice", Email: "alice@example.com",
		Local: authgorm.DefaultLocalAccounts, Grants: authgorm.DefaultGrantAccounts, OAuth: authgorm.DefaultOAuthAccounts, AllowOAuthCreate: true,
		Read: func(ctx context.Context, tx *gorm.DB, id int64) (accounttest.Snapshot, error) {
			var row struct {
				ID                                                    int64
				Username, Email, PasswordHash                         string
				Active                                                bool
				FailedLoginAttempts                                   int
				LockedUntil, EmailVerifiedAt, LastLoginAt, LastSeenAt *time.Time
			}
			err := tx.WithContext(ctx).Table("users").Where("id = ?", id).Take(&row).Error
			return accounttest.Snapshot{Credential: auth.Credential{ID: row.ID, Username: row.Username, PasswordHash: row.PasswordHash, Active: row.Active, FailedLoginAttempts: row.FailedLoginAttempts, LockedUntil: row.LockedUntil}, Email: row.Email, VerifiedAt: contractTime(row.EmailVerifiedAt), LastLoginAt: contractTime(row.LastLoginAt), LastSeenAt: contractTime(row.LastSeenAt)}, err
		},
		AssertDomain: func(t *testing.T, tx *gorm.DB, id int64) {
			t.Helper()
			var row struct{ ProjectField string }
			if err := tx.Table("users").Where("id = ?", id).Take(&row).Error; err != nil {
				t.Fatal(err)
			}
			if row.ProjectField != "preserved" {
				t.Fatal("stock adapter overwrote Project-owned data")
			}
		},
	}
}

// contractTime maps SQL NULL to the helper's explicit zero-time convention.
func contractTime(value *time.Time) time.Time {
	if value == nil {
		return time.Time{}
	}
	return *value
}

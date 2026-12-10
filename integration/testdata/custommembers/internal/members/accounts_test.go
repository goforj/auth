//go:build sqlite

package members

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm/accounttest"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// TestProjectAccountContract checks the actual Project adapters without substituting a stock users table.
func TestProjectAccountContract(t *testing.T) { accounttest.Check(t, memberContractFixture) }

// memberContractFixture owns its isolated test schema and required organization data.
func memberContractFixture(t *testing.T, seed accounttest.Seed) accounttest.Fixture {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "contract.sqlite")+"?_busy_timeout=5000"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	if err := db.AutoMigrate(&Member{}); err != nil {
		t.Fatal(err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("Contract-password!"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	row := Member{Handle: "contract-member", Address: "contract-member@example.test", Secret: string(hash), Enabled: seed.Active, Failures: seed.Failures, BlockedUntil: seed.LockedUntil, OrganizationID: 42, Name: "Project-owned profile"}
	if err := db.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	bindings := BindAccounts(func() (*gorm.DB, error) { return db, nil })
	return accounttest.Fixture{
		DB: db, ID: row.ID, Login: row.Handle, Email: row.Address,
		Local: bindings.Local, Grants: bindings.Grants, OAuth: bindings.OAuth,
		Read: func(ctx context.Context, tx *gorm.DB, id int64) (accounttest.Snapshot, error) {
			var row Member
			err := tx.WithContext(ctx).First(&row, id).Error
			return accounttest.Snapshot{Credential: auth.Credential{ID: row.ID, Username: row.Handle, PasswordHash: row.Secret, Active: row.Enabled, FailedLoginAttempts: row.Failures, LockedUntil: row.BlockedUntil}, Email: row.Address, VerifiedAt: memberContractTime(row.VerifiedAt), LastLoginAt: memberContractTime(row.SignedInAt), LastSeenAt: memberContractTime(row.SeenAt)}, err
		},
		AssertDomain: func(t *testing.T, tx *gorm.DB, id int64) {
			t.Helper()
			var row Member
			if err := tx.First(&row, id).Error; err != nil {
				t.Fatal(err)
			}
			if row.OrganizationID != 42 || row.Name != "Project-owned profile" {
				t.Fatal("account adapter overwrote organization or Project profile")
			}
		},
	}
}

// memberContractTime preserves the contract's explicit SQL NULL convention.
func memberContractTime(value *time.Time) time.Time {
	if value == nil {
		return time.Time{}
	}
	return *value
}

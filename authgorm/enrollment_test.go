package authgorm_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// invitation is application-owned admission data, including the authoritative organization.
type invitation struct {
	ID             string `gorm:"primaryKey"`
	Email          string
	OrganizationID int64
	Consumed       bool
}

// member demonstrates an application schema requiring domain data absent from auth.NewAccount.
type member struct {
	ID             int64  `gorm:"primaryKey"`
	Username       string `gorm:"uniqueIndex"`
	Email          string
	PasswordHash   string
	OrganizationID int64 `gorm:"not null;check:organization_id > 0"`
}

// openEnrollment opens independent App pools against the same physical database.
func openEnrollment(t *testing.T, path string) (*gorm.DB, *authgorm.Enrollment) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(path+"?_busy_timeout=5000&_foreign_keys=on"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	return db, authgorm.NewEnrollment(func() (*gorm.DB, error) { return db, nil }, auth.PasswordPolicy{MinLength: 8})
}

// TestStockEnrollment uses the same callback entry point as custom domain accounts.
func TestStockEnrollment(t *testing.T) {
	db, enrollment := openEnrollment(t, filepath.Join(t.TempDir(), "stock.db"))
	if err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE, password_hash TEXT, display_name TEXT, active BOOLEAN, created_at DATETIME, updated_at DATETIME, private_field TEXT DEFAULT 'project value')`).Error; err != nil {
		t.Fatal(err)
	}
	input := auth.LocalCredentials{Username: " alice ", Email: " alice@example.com ", Password: "Secret-pass", Active: true}
	id, err := enrollment.CreateLocal(context.Background(), input, authgorm.CreateAccount)
	if err != nil || id <= 0 {
		t.Fatalf("id = %d, error = %v", id, err)
	}
	var row struct {
		Username     string
		Email        string
		ID           int64
		DisplayName  string
		PasswordHash string
		Active       bool
		PrivateField string
	}
	if err := db.Table("users").Where("id = ?", id).Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.Username != "alice" || row.Email != "alice@example.com" || row.DisplayName != "alice" || !row.Active || row.PrivateField != "project value" {
		t.Fatalf("unexpected stored fields: %+v", row)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(row.PasswordHash), []byte(input.Password)); err != nil {
		t.Fatal(err)
	}
	if id, err := enrollment.CreateLocal(context.Background(), input, authgorm.CreateAccount); err == nil || id != 0 {
		t.Fatalf("duplicate account id = %d, error = %v", id, err)
	}
}

// TestInvitationEnrollment proves rollback and single-use admission through normal application composition.
func TestInvitationEnrollment(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "invite.db")
	db, first := openEnrollment(t, path)
	_, second := openEnrollment(t, path)
	if err := db.AutoMigrate(&invitation{}, &member{}); err != nil {
		t.Fatal(err)
	}
	invite := invitation{ID: "proof", Email: "alice@example.com", OrganizationID: 42}
	if err := db.Create(&invite).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&member{Username: "taken", OrganizationID: 1}).Error; err != nil {
		t.Fatal(err)
	}
	denied := errors.New("invitation denied")
	mismatch := errors.New("invitation email mismatch")
	input := struct {
		InviteCode  string
		Credentials auth.LocalCredentials
	}{
		InviteCode: "proof", Credentials: auth.LocalCredentials{Username: "taken", Email: invite.Email, Password: "Secret-pass"},
	}
	create := func(ctx context.Context, tx *gorm.DB, account auth.NewAccount) (int64, error) {
		claim := tx.WithContext(ctx).Model(&invitation{}).Where("id = ? AND consumed = ?", input.InviteCode, false).Update("consumed", true)
		if claim.Error != nil {
			return 0, claim.Error
		}
		if claim.RowsAffected != 1 {
			return 0, denied
		}
		var claimed invitation
		if err := tx.WithContext(ctx).First(&claimed, "id = ?", input.InviteCode).Error; err != nil {
			return 0, err
		}
		if claimed.Email != account.Email {
			return 0, mismatch
		}
		row := member{Username: account.Username, Email: account.Email, PasswordHash: account.PasswordHash, OrganizationID: claimed.OrganizationID}
		if err := tx.WithContext(ctx).Create(&row).Error; err != nil {
			return 0, err
		}
		return row.ID, nil
	}
	if id, err := first.CreateLocal(ctx, input.Credentials, create); err == nil || id != 0 {
		t.Fatalf("failed insert id = %d, error = %v", id, err)
	}
	assertUnused(t, db, input.InviteCode)
	input.Credentials.Username = "alice"
	input.Credentials.Email = "wrong@example.com"
	if id, err := first.CreateLocal(ctx, input.Credentials, create); !errors.Is(err, mismatch) || id != 0 {
		t.Fatalf("mismatch id = %d, error = %v", id, err)
	}
	assertUnused(t, db, input.InviteCode)
	input.Credentials.Email = invite.Email
	start := make(chan struct{})
	type result struct {
		id  int64
		err error
	}
	results := make(chan result, 2)
	for _, enrollment := range []*authgorm.Enrollment{first, second} {
		go func(enrollment *authgorm.Enrollment) {
			<-start
			id, err := enrollment.CreateLocal(ctx, input.Credentials, create)
			results <- result{id, err}
		}(enrollment)
	}
	close(start)
	var winner int64
	for i := 0; i < 2; i++ {
		got := <-results
		if got.err == nil {
			if winner != 0 || got.id <= 0 {
				t.Fatal("more than one invitation enrollment succeeded")
			}
			winner = got.id
		} else if !errors.Is(got.err, denied) || got.id != 0 {
			t.Fatalf("losing enrollment id = %d, error = %v", got.id, got.err)
		}
	}
	if winner == 0 {
		t.Fatal("no enrollment succeeded")
	}
	var got member
	if err := db.First(&got, winner).Error; err != nil || got.OrganizationID != 42 {
		t.Fatalf("organization = %d, error = %v", got.OrganizationID, err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(got.PasswordHash), []byte(input.Credentials.Password)); err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := db.Model(&member{}).Count(&count).Error; err != nil || count != 2 {
		t.Fatalf("member count = %d, error = %v", count, err)
	}
	if id, err := second.CreateLocal(ctx, input.Credentials, create); !errors.Is(err, denied) || id != 0 {
		t.Fatalf("replay id = %d, error = %v", id, err)
	}
}

// assertUnused checks that failed domain work did not consume admission.
func assertUnused(t *testing.T, db *gorm.DB, code string) {
	t.Helper()
	var invite invitation
	if err := db.First(&invite, "id = ?", code).Error; err != nil || invite.Consumed {
		t.Fatalf("invitation consumed = %v, error = %v", invite.Consumed, err)
	}
}

// TestEnrollmentFailures preserves callback, policy, connection, cancellation, begin, and commit errors.
func TestEnrollmentFailures(t *testing.T) {
	ctx := context.Background()
	db, enrollment := openEnrollment(t, filepath.Join(t.TempDir(), "failures.db"))
	if err := db.AutoMigrate(&member{}); err != nil {
		t.Fatal(err)
	}
	input := auth.LocalCredentials{Password: "Secret-pass"}
	target := errors.New("application failure")
	for _, tc := range []struct {
		name      string
		id        int64
		err, want error
	}{
		{"callback", 17, target, target},
		{"zero ID", 0, nil, authgorm.ErrInvalidAccountID},
		{"negative ID", -1, nil, authgorm.ErrInvalidAccountID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, err := enrollment.CreateLocal(ctx, input, func(ctx context.Context, tx *gorm.DB, account auth.NewAccount) (int64, error) {
				if err := tx.WithContext(ctx).Create(&member{Username: tc.name, OrganizationID: 1}).Error; err != nil {
					return 0, err
				}
				return tc.id, tc.err
			})
			if id != 0 || !errors.Is(err, tc.want) {
				t.Fatalf("id = %d, error = %v", id, err)
			}
			var count int64
			if err := db.Model(&member{}).Count(&count).Error; err != nil || count != 0 {
				t.Fatalf("count = %d, error = %v", count, err)
			}
		})
	}
	called := false
	never := func(context.Context, *gorm.DB, auth.NewAccount) (int64, error) { called = true; return 1, nil }
	failed := authgorm.NewEnrollment(func() (*gorm.DB, error) { return nil, target }, auth.PasswordPolicy{MinLength: 8})
	if id, err := failed.CreateLocal(ctx, input, never); id != 0 || !errors.Is(err, target) {
		t.Fatalf("connection id = %d, error = %v", id, err)
	}
	if id, err := failed.CreateLocal(ctx, auth.LocalCredentials{}, never); id != 0 || !errors.Is(err, auth.ErrWeakPassword) {
		t.Fatalf("policy id = %d, error = %v", id, err)
	}
	longPassword := auth.LocalCredentials{Password: strings.Repeat("a", 73)}
	if id, err := failed.CreateLocal(ctx, longPassword, never); id != 0 || !errors.Is(err, bcrypt.ErrPasswordTooLong) {
		t.Fatalf("hash id = %d, error = %v", id, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if id, err := failed.CreateLocal(cancelled, input, never); id != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel id = %d, error = %v", id, err)
	}
	if err := db.Exec(`CREATE TABLE children (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES members(id) DEFERRABLE INITIALLY DEFERRED)`).Error; err != nil {
		t.Fatal(err)
	}
	id, err := enrollment.CreateLocal(ctx, input, func(ctx context.Context, tx *gorm.DB, account auth.NewAccount) (int64, error) {
		return 1, tx.Exec(`INSERT INTO children (parent_id) VALUES (999)`).Error
	})
	if id != 0 || err == nil {
		t.Fatalf("commit id = %d, error = %v", id, err)
	}
	var count int64
	if err := db.Table("children").Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("commit rollback count = %d, error = %v", count, err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
	if id, err := enrollment.CreateLocal(ctx, input, never); id != 0 || err == nil {
		t.Fatalf("begin id = %d, error = %v", id, err)
	}
	if called {
		t.Fatal("callback ran after preparation or infrastructure failure")
	}
}

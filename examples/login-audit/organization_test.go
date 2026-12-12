package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/examples/internal/demo"
	"gorm.io/gorm"
)

// handlePattern keeps the qualified login below the generated identifier column's 191 characters.
var handlePattern = regexp.MustCompile("^[a-z0-9_-]{1,64}$")

// organizationLogin qualifies the normalized handle before the login throttle or account lookup runs.
// The App obtains organizationID from its resolved tenant, never from the submitted username.
func organizationLogin(organizationID int64, handle string) (string, error) {
	handle = strings.ToLower(strings.TrimSpace(handle))
	if organizationID <= 0 || !handlePattern.MatchString(handle) {
		return "", auth.ErrInvalidCredentials
	}
	return fmt.Sprintf("%d/%s", organizationID, handle), nil
}

// organizationAccounts keeps stock account writes but limits lookup to a qualified username.
type organizationAccounts struct {
	authgorm.LocalAccounts
	tx *gorm.DB
}

// ByLogin prevents a matching address from taking precedence over the Project's scoped username.
func (a organizationAccounts) ByLogin(ctx context.Context, login string) (auth.Credential, error) {
	var row auth.Credential
	err := a.tx.WithContext(ctx).Table("users").
		Select("id, username, password_hash, active, failed_login_attempts, locked_until").
		Where("username = ?", login).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return auth.Credential{}, auth.ErrAccountNotFound
	}
	return row, err
}

// TestOrganizationLogin keeps Alice's two accounts independent behind a shared IP address.
func TestOrganizationLogin(t *testing.T) {
	db := auditDB(t)
	for _, sql := range []string{demo.Accounts, auditSchema,
		"ALTER TABLE users ADD COLUMN public_id TEXT",
		"CREATE UNIQUE INDEX users_public_id ON users(public_id)",
	} {
		if err := db.Exec(sql).Error; err != nil {
			t.Fatal(err)
		}
	}
	open := func() (*gorm.DB, error) { return db, nil }
	accounts := authgorm.NewEnrollment(open, auth.PasswordPolicy{MinLength: 12})
	ctx := t.Context()
	ids := map[int64]int64{}
	for _, org := range []int64{1, 2} {
		username, err := organizationLogin(org, "Alice")
		if err != nil {
			t.Fatal(err)
		}
		account := auth.LocalCredentials{Username: username, Email: fmt.Sprintf("alice%d@example.test", org), Password: fmt.Sprintf("example-password-%d", org), Active: true}
		id, err := accounts.CreateLocal(ctx, account, func(ctx context.Context, tx *gorm.DB, account auth.NewAccount) (int64, error) {
			id, err := authgorm.CreateAccount(ctx, tx, account)
			if err != nil {
				return 0, err
			}
			publicID := fmt.Sprintf("338be8cf-2169-4384-bdea-%012d", org)
			return id, tx.Table("users").Where("id = ?", id).Update("public_id", publicID).Error
		})
		if err != nil {
			t.Fatal(err)
		}
		ids[org] = id
	}
	bind := withAudit(func(tx *gorm.DB) authgorm.LocalAccounts {
		return organizationAccounts{authgorm.DefaultLocalAccounts(tx), tx}
	})
	login := authgorm.NewLocalAuthentication(open, bind, auth.LoginPolicy{RateLimitAttempts: 2})
	attempt := func(org int64, handle, password string) (auth.LoginResult, error) {
		identifier, err := organizationLogin(org, handle)
		if err != nil {
			return auth.LoginResult{}, err
		}
		return login.Authenticate(ctx, auth.LoginInput{Login: identifier, Password: password, IPAddress: "192.0.2.10"})
	}
	for _, test := range []struct {
		org              int64
		handle, password string
		want             error
	}{
		{0, "alice", "example-password-1", auth.ErrInvalidCredentials},
		{1, "2/alice", "example-password-2", auth.ErrInvalidCredentials},
		{1, "missing", "example-password-1", auth.ErrInvalidCredentials},
		{1, "Alice", "example-password-2", auth.ErrInvalidCredentials},
		{2, "alice", "example-password-2", nil},
		{1, " ALICE ", "example-password-2", auth.ErrRateLimited},
		{2, "alice", "example-password-2", nil},
		{1, "alice", "example-password-1", auth.ErrRateLimited},
	} {
		result, err := attempt(test.org, test.handle, test.password)
		if !errors.Is(err, test.want) || (err == nil && result.AccountID != ids[test.org]) {
			t.Fatalf("organization %d: got account %d and error %v, want %v", test.org, result.AccountID, err, test.want)
		}
	}
	var count int64
	if err := db.Table("login_events").Joins("JOIN users ON users.id = login_events.user_id").Where("public_id = ?", "338be8cf-2169-4384-bdea-000000000002").Count(&count).Error; err != nil || count != 2 {
		t.Fatalf("second organization's public ID has %d sign-ins: %v", count, err)
	}
}

package main

import (
	"context"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"gorm.io/gorm"
)

// example:audit
// withAudit wraps the App's existing binding so each operation retains its own database handle.
func withAudit(bind func(*gorm.DB) authgorm.LocalAccounts) func(*gorm.DB) authgorm.LocalAccounts {
	return func(tx *gorm.DB) authgorm.LocalAccounts {
		return auditedAccounts{bind(tx), tx}
	}
}

// auditedAccounts extends the adapter bound to this operation.
type auditedAccounts struct {
	authgorm.LocalAccounts
	tx *gorm.DB
}

// CompleteLogin records a sign-in only after the account passes the final credential check.
func (a auditedAccounts) CompleteLogin(ctx context.Context, user auth.Credential, now time.Time) (bool, error) {
	ok, err := a.LocalAccounts.CompleteLogin(ctx, user, now)
	if err != nil || !ok {
		return false, err
	}
	err = a.tx.WithContext(ctx).Exec(
		"INSERT INTO login_events (user_id, signed_in_at) VALUES (?, ?)", user.ID, now,
	).Error
	return err == nil, err
}

// example:end-audit

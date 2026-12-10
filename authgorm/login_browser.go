package authgorm

import (
	"context"
	"time"

	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
)

// WithBrowserSessions selects optional browser state for Projects that have applied its forward migration.
// The returned copy leaves the original authenticator and its legacy-schema behavior unchanged.
func (login *LocalAuthentication) WithBrowserSessions(idle time.Duration) *LocalAuthentication {
	copy := *login
	copy.browserSessions, copy.browserIdle = true, idle
	return &copy
}

// createSession keeps the browser marker in the account/login transaction without changing unadopted schemas.
func (login *LocalAuthentication) createSession(ctx context.Context, tx *gorm.DB, accountID int64, ttl time.Duration, client gormsession.Client) (gormsession.Record, session.RefreshToken, error) {
	open := func() (*gorm.DB, error) { return tx, nil }
	if login.browserSessions {
		return gormsession.NewBrowser(open, login.browserIdle).Create(ctx, accountID, ttl, client)
	}
	return gormsession.New(open, 0).Create(ctx, accountID, ttl, client)
}

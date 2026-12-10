package authgorm

import (
	"context"
	"time"

	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
)

// WithBrowserSessions selects optional browser session metadata after its forward migration is applied.
// The returned copy preserves the original lifecycle's compatibility with existing session schemas.
func (flows *OAuth) WithBrowserSessions(idle time.Duration) *OAuth {
	copy := *flows
	copy.browserSessions = true
	copy.options.SessionIdleTTL = idle
	return &copy
}

// createOAuthSession commits optional browser metadata in the same account/identity transaction.
func (flows *OAuth) createOAuthSession(ctx context.Context, tx *gorm.DB, accountID int64, client gormsession.Client) (gormsession.Record, session.RefreshToken, error) {
	open := func() (*gorm.DB, error) { return tx, nil }
	if flows.browserSessions {
		return gormsession.NewBrowser(open, flows.options.SessionIdleTTL).Create(ctx, accountID, flows.options.SessionTTL, client)
	}
	return gormsession.New(open, flows.options.SessionIdleTTL).Create(ctx, accountID, flows.options.SessionTTL, client)
}

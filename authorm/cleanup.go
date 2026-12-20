package authorm

import (
	"context"
	"time"

	"github.com/goforj/auth/authorm/internal/records"
	"github.com/goforj/auth/session/ormsession"
	"goforj.dev/orm"
)

// CleanupExpiredSessions removes expired rows in bounded transactions. The optional
// callback can evict cached session IDs after each successful batch.
func (s Store) CleanupExpiredSessions(ctx context.Context, now time.Time, evict func([]string)) (int64, error) {
	const batch = 256
	var total int64
	for {
		var ids []string
		var count int64
		err := s.within(ctx, func(tx Store) error {
			q := tx.db.Query[ormsession.Record]().Where("expires_at <= ?", now.UTC())
			page := q.OrderBy("id").Limit(batch)
			if tx.dialect != orm.SQLite {
				page = page.ForUpdate()
			}
			var err error
			ids, err = orm.Pluck[string](ctx, page, "id")
			if err != nil || len(ids) == 0 {
				return err
			}
			count, err = q.WhereIn("id", ids).Delete(ctx)
			return err
		})
		if err != nil {
			return total, err
		}
		total += count
		if evict != nil && len(ids) > 0 {
			evict(ids)
		}
		if len(ids) < batch || count == 0 {
			return total, nil
		}
	}
}

// CleanupExpiredPasswordResets retires used and expired password reset links.
func (s Store) CleanupExpiredPasswordResets(ctx context.Context, now time.Time) (int64, error) {
	return s.db.Query[records.AuthPasswordReset]().
		Filter(records.AuthPasswordResets().ExpiresAt.Lte(now.UTC()).Or(records.AuthPasswordResets().UsedAt.IsNotNull())).
		Delete(ctx)
}

// CleanupExpiredEmailVerifications removes used and expired verification links.
func (s Store) CleanupExpiredEmailVerifications(ctx context.Context, now time.Time) (int64, error) {
	return s.db.Query[records.AuthEmailVerification]().
		Filter(records.AuthEmailVerifications().ExpiresAt.Lte(now.UTC()).Or(records.AuthEmailVerifications().UsedAt.IsNotNull())).
		Delete(ctx)
}

// CleanupExpiredLoginAttempts preserves counters for login windows still in progress.
func (s Store) CleanupExpiredLoginAttempts(ctx context.Context, now time.Time) (int64, error) {
	return s.db.Query[records.AuthLoginAttempt]().
		Filter(records.AuthLoginAttempts().BlockedUntil.Lte(now.UTC())).
		Delete(ctx)
}

// CleanupExpiredOAuthStates removes consumed and expired requests in apps with providers.
func (s Store) CleanupExpiredOAuthStates(ctx context.Context, now time.Time) (int64, error) {
	return s.db.Query[records.AuthOAuthState]().
		Filter(records.AuthOAuthStates().ExpiresAt.Lte(now.UTC()).Or(records.AuthOAuthStates().UsedAt.IsNotNull())).
		Delete(ctx)
}

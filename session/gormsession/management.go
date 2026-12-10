package gormsession

import (
	"context"
	"time"
)

// ActiveForAccount lists the account's usable sessions at the supplied time, newest first.
func (s *Store) ActiveForAccount(ctx context.Context, accountID int64, at time.Time) ([]Record, error) {
	if accountID <= 0 {
		return nil, ErrInactive
	}
	db, err := s.open()
	if err != nil {
		return nil, err
	}
	var rows []Record
	err = s.activeRows(ctx, db, at.UTC()).Where("user_id = ?", accountID).
		Order("created_at DESC, id ASC").Find(&rows).Error
	return rows, err
}

// RevokeForAccount revokes every session for an account in one write, except the session to keep.
// Pass an empty keepID for logout everywhere. Existing revocation timestamps survive retries.
func (s *Store) RevokeForAccount(ctx context.Context, accountID int64, keepID string, at time.Time) error {
	if accountID <= 0 {
		return ErrInactive
	}
	db, err := s.open()
	if err != nil {
		return err
	}
	q := db.WithContext(ctx).Model(&Record{}).Where("user_id = ? AND revoked_at IS NULL", accountID)
	if keepID != "" {
		q = q.Where("id <> ?", keepID)
	}
	at = at.UTC()
	return q.Updates(map[string]any{"revoked_at": at, "updated_at": at, "last_seen_at": at}).Error
}

// DeleteExpired removes rows whose absolute expiration has passed, including the cutoff instant.
// A revoked or idle session stays available for the Project's normal retention period.
func (s *Store) DeleteExpired(ctx context.Context, at time.Time) (int64, error) {
	db, err := s.open()
	if err != nil {
		return 0, err
	}
	result := db.WithContext(ctx).Where("expires_at <= ?", at.UTC()).Delete(&Record{})
	return result.RowsAffected, result.Error
}

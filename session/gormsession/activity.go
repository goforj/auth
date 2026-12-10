package gormsession

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
)

// Touch records current activity only while the owned session remains live at the database write.
// The guarded update cannot revive a session that expired while its account was being loaded.
func (store *Store) Touch(ctx context.Context, accountID int64, id string) (time.Time, error) {
	if accountID <= 0 || id == "" {
		return time.Time{}, ErrInactive
	}
	db, err := store.open()
	if err != nil {
		return time.Time{}, err
	}
	now := time.Now().UTC()
	result := store.live(ctx, db, id, now).Where("user_id = ?", accountID).Updates(map[string]any{"last_seen_at": now, "updated_at": now})
	if result.Error != nil {
		return time.Time{}, result.Error
	}
	if result.RowsAffected == 1 {
		return now, nil
	}
	var row Record
	err = store.live(ctx, db, id, time.Now().UTC()).Where("user_id = ?", accountID).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return time.Time{}, ErrInactive
	}
	if err != nil {
		return time.Time{}, err
	}
	return now, nil
}

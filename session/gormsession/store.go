// Package gormsession manages persistent GoForj browser sessions on an application-owned GORM connection.
package gormsession

import (
	"context"
	"errors"
	"time"

	"github.com/goforj/auth/session"
	"gorm.io/gorm"
)

// ErrInactive means the presented session is missing, expired, revoked, or no longer current.
var ErrInactive = errors.New("auth: inactive session")

// Record maps the existing auth_sessions table. Projects own its migrations.
type Record struct {
	ID               string     `gorm:"column:id;primaryKey" json:"id"`
	UserID           int64      `gorm:"column:user_id" json:"user_id"`
	RefreshTokenHash string     `gorm:"column:refresh_token_hash" json:"-"`
	RefreshRotatedAt *time.Time `gorm:"column:refresh_rotated_at" json:"refresh_rotated_at"`
	ExpiresAt        time.Time  `gorm:"column:expires_at" json:"expires_at"`
	RevokedAt        *time.Time `gorm:"column:revoked_at" json:"revoked_at"`
	LastSeenAt       *time.Time `gorm:"column:last_seen_at" json:"last_seen_at"`
	UserAgent        string     `gorm:"column:user_agent" json:"user_agent"`
	IPAddress        string     `gorm:"column:ip_address" json:"ip_address"`
	CreatedAt        time.Time  `gorm:"column:created_at" json:"created_at"`
	UpdatedAt        time.Time  `gorm:"column:updated_at" json:"updated_at"`
}

// TableName preserves the session table used by existing GoForj Projects.
func (Record) TableName() string { return "auth_sessions" }

// Client identifies the browser in the account owner's session list.
type Client struct {
	UserAgent string
	IPAddress string
}

// Store applies session transitions on the authoritative database.
type Store struct {
	open func() (*gorm.DB, error)
	idle time.Duration
}

// New binds the application's connection provider and idle timeout. A nonpositive timeout disables idle expiry.
func New(open func() (*gorm.DB, error), idle time.Duration) *Store {
	return &Store{open: open, idle: idle}
}

// Create opens a session for an account the application has authenticated.
func (s *Store) Create(ctx context.Context, accountID int64, ttl time.Duration, client Client) (Record, session.RefreshToken, error) {
	if accountID <= 0 || ttl <= 0 {
		return Record{}, session.RefreshToken{}, ErrInactive
	}
	id, err := session.NewSessionID()
	if err != nil {
		return Record{}, session.RefreshToken{}, err
	}
	token, err := session.NewRefreshToken(id)
	if err != nil {
		return Record{}, session.RefreshToken{}, err
	}
	db, err := s.open()
	if err != nil {
		return Record{}, session.RefreshToken{}, err
	}
	now := time.Now().UTC()
	row := Record{
		ID: id, UserID: accountID, RefreshTokenHash: token.Digest(),
		ExpiresAt: now.Add(ttl), LastSeenAt: &now,
		UserAgent: client.UserAgent, IPAddress: client.IPAddress,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := db.WithContext(ctx).Create(&row).Error; err != nil {
		return Record{}, session.RefreshToken{}, err
	}
	return row, token, nil
}

// live scopes both reads and conditional writes to the same eligibility rules.
func (s *Store) live(ctx context.Context, db *gorm.DB, id string, now time.Time) *gorm.DB {
	return s.activeRows(ctx, db, now).Where("id = ?", id)
}

// activeRows keeps listing and credential checks consistent at the absolute and idle boundaries.
func (s *Store) activeRows(ctx context.Context, db *gorm.DB, now time.Time) *gorm.DB {
	q := db.WithContext(ctx).Model(&Record{}).Where("revoked_at IS NULL AND expires_at > ?", now)
	if s.idle > 0 {
		q = q.Where("COALESCE(last_seen_at, created_at) > ?", now.Add(-s.idle))
	}
	return q
}

// Active reads committed session state. The caller must match its owner to the verified access token.
func (s *Store) Active(ctx context.Context, id string) (Record, error) {
	db, err := s.open()
	if err != nil {
		return Record{}, err
	}
	var row Record
	err = s.live(ctx, db, id, time.Now().UTC()).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Record{}, ErrInactive
	}
	return row, err
}

// Rotate consumes the current refresh secret and returns its successor only to the successful writer.
func (s *Store) Rotate(ctx context.Context, presented session.RefreshToken, ttl time.Duration, client Client) (session.RefreshToken, time.Time, error) {
	if presented.SessionID() == "" || ttl <= 0 {
		return session.RefreshToken{}, time.Time{}, ErrInactive
	}
	next, err := session.NewRefreshToken(presented.SessionID())
	if err != nil {
		return session.RefreshToken{}, time.Time{}, err
	}
	expires, err := s.update(ctx, presented, ttl, client, &next)
	if err != nil {
		return session.RefreshToken{}, time.Time{}, err
	}
	return next, expires, nil
}

// Renew extends a session while preserving its current refresh secret during browser recovery.
func (s *Store) Renew(ctx context.Context, presented session.RefreshToken, ttl time.Duration, client Client) (time.Time, error) {
	if presented.SessionID() == "" || ttl <= 0 {
		return time.Time{}, ErrInactive
	}
	return s.update(ctx, presented, ttl, client, nil)
}

// update compares the persisted digest in the write so competing processes cannot both rotate or revive a session.
func (s *Store) update(ctx context.Context, presented session.RefreshToken, ttl time.Duration, client Client, next *session.RefreshToken) (time.Time, error) {
	db, err := s.open()
	if err != nil {
		return time.Time{}, err
	}
	now := time.Now().UTC()
	expires := now.Add(ttl)
	changes := map[string]any{
		"last_seen_at": now, "updated_at": now, "expires_at": expires,
		"user_agent": client.UserAgent, "ip_address": client.IPAddress,
	}
	if next != nil {
		changes["refresh_rotated_at"] = now
		changes["refresh_token_hash"] = next.Digest()
	}
	result := s.live(ctx, db, presented.SessionID(), now).Where("refresh_token_hash = ?", presented.Digest()).Updates(changes)
	if result.Error != nil {
		return time.Time{}, result.Error
	}
	if result.RowsAffected != 1 {
		if next == nil && result.RowsAffected == 0 {
			// MySQL reports zero changed rows for a matching renewal within the stored second.
			// Rechecking eligibility gives that no-op renewal a current committed decision.
			var row Record
			err := s.live(ctx, db, presented.SessionID(), time.Now().UTC()).
				Where("refresh_token_hash = ?", presented.Digest()).Take(&row).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return time.Time{}, ErrInactive
			}
			if err != nil {
				return time.Time{}, err
			}
			return row.ExpiresAt, nil
		}
		return time.Time{}, ErrInactive
	}
	return expires, nil
}

// Revoke ends an owned session. Repeating logout succeeds without changing the original revocation time.
func (s *Store) Revoke(ctx context.Context, accountID int64, id string) error {
	if accountID <= 0 || id == "" {
		return ErrInactive
	}
	db, err := s.open()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	return db.WithContext(ctx).Model(&Record{}).Where("id = ? AND user_id = ? AND revoked_at IS NULL", id, accountID).
		Updates(map[string]any{"revoked_at": now, "updated_at": now, "last_seen_at": now}).Error
}

// Authenticate verifies the access token and checks the session's current owner and eligibility in the database.
// The application remains responsible for account eligibility and domain authorization.
func (s *Store) Authenticate(ctx context.Context, signer *session.AccessTokens, encoded string) (Record, error) {
	access, err := signer.Verify(encoded)
	if err != nil {
		return Record{}, err
	}
	row, err := s.Active(ctx, access.SessionID)
	if err != nil {
		return Record{}, err
	}
	if row.UserID != access.AccountID {
		return Record{}, ErrInactive
	}
	return row, nil
}

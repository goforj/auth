package gormsession

import (
	"context"
	"errors"
	"time"

	"github.com/goforj/auth/session"
	"gorm.io/gorm"
)

// browserGraceWindow limits protected-request recovery to the immediate committed predecessor.
const browserGraceWindow = 2 * time.Second

// BrowserStore adds browser expiry tracking to Projects that have applied the optional browser migration.
// New and Store retain their original schema contract for consumers that have not adopted these columns.
type BrowserStore struct{ store *Store }

// NewBrowser binds browser transitions without opening the database or applying migrations.
func NewBrowser(open func() (*gorm.DB, error), idle time.Duration) *BrowserStore {
	return &BrowserStore{store: New(open, idle)}
}

// browserRecord pairs optional browser metadata with the existing server-authoritative session row.
type browserRecord struct {
	Session                   Record `gorm:"embedded"`
	BrowserRefreshExpiresAt   *time.Time
	BrowserRefreshTokenHash   string
	PreviousRefreshTokenHash  string
	PreviousRefreshValidUntil *time.Time
	PreviousRefreshUserAgent  string
	PreviousRefreshIPAddress  string
}

// TableName keeps optional browser state in the Project-owned session table.
func (browserRecord) TableName() string { return "auth_sessions" }

// BrowserRecovery publishes a refresh credential only for the committed CAS winner.
type BrowserRecovery struct {
	Record           Record
	Refresh          session.RefreshToken
	BrowserExpiresAt time.Time
	Predecessor      bool
}

// Create commits initial browser expiry and the session together so metadata failure cannot publish a credential.
func (browser *BrowserStore) Create(ctx context.Context, accountID int64, ttl time.Duration, client Client) (Record, session.RefreshToken, error) {
	if accountID <= 0 || ttl <= 0 {
		return Record{}, session.RefreshToken{}, ErrInactive
	}
	db, err := browser.store.open()
	if err != nil {
		return Record{}, session.RefreshToken{}, err
	}
	var row Record
	var refresh session.RefreshToken
	err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		row, refresh, err = New(func() (*gorm.DB, error) { return tx, nil }, browser.store.idle).Create(ctx, accountID, ttl, client)
		if err != nil {
			return err
		}
		result := tx.Model(&browserRecord{}).Where("id = ? AND refresh_token_hash = ?", row.ID, refresh.Digest()).Updates(map[string]any{
			"browser_refresh_expires_at": row.ExpiresAt, "browser_refresh_token_hash": refresh.Digest(),
		})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrInactive
		}
		return nil
	})
	if err != nil {
		return Record{}, session.RefreshToken{}, err
	}
	return row, refresh, nil
}

// Rotate keeps the explicit endpoint strict while recording the actual newly minted browser lifetime.
func (browser *BrowserStore) Rotate(ctx context.Context, presented session.RefreshToken, ttl time.Duration, client Client) (session.RefreshToken, time.Time, error) {
	if presented.SessionID() == "" || ttl <= 0 {
		return session.RefreshToken{}, time.Time{}, ErrInactive
	}
	db, err := browser.store.open()
	if err != nil {
		return session.RefreshToken{}, time.Time{}, err
	}
	now := time.Now().UTC()
	next, err := session.NewRefreshToken(presented.SessionID())
	if err != nil {
		return session.RefreshToken{}, time.Time{}, err
	}
	expires := now.Add(ttl)
	changes := browserRotation(presented, next, expires, now, client)
	changes["expires_at"] = expires
	result := browser.store.live(ctx, db, presented.SessionID(), now).Where("refresh_token_hash = ?", presented.Digest()).Updates(changes)
	if result.Error != nil {
		return session.RefreshToken{}, time.Time{}, result.Error
	}
	if result.RowsAffected != 1 {
		return session.RefreshToken{}, time.Time{}, ErrInactive
	}
	return next, expires, nil
}

// AuthenticateRefresh verifies possession before the App loads a profile or records activity.
// Only protected-request recovery may accept the immediate predecessor. Explicit refresh must
// require the current credential and still call Rotate to commit its single-use transition.
func (browser *BrowserStore) AuthenticateRefresh(ctx context.Context, presented session.RefreshToken, client Client, allowPredecessor bool) (Record, error) {
	if presented.SessionID() == "" {
		return Record{}, ErrInactive
	}
	db, err := browser.store.open()
	if err != nil {
		return Record{}, err
	}
	row, err := readBrowserRecord(browser.store.live(ctx, db, presented.SessionID(), time.Now().UTC()))
	if err != nil {
		return Record{}, err
	}
	if presented.Matches(row.Session.RefreshTokenHash) {
		return row.Session, nil
	}
	if !allowPredecessor {
		return Record{}, ErrInactive
	}
	proof, err := browser.predecessor(row, presented, client, time.Now().UTC())
	return proof.Record, err
}

// Recover extends browser continuity only for the current refresh of the already verified account and session.
// extendServer selects expired-access recovery, which also slides server expiry without a browser rotation.
// Valid access extends server expiry only together with a necessary browser rotation.
// Immediate predecessors may recover access alone during grace and never receive any refresh credential.
func (browser *BrowserStore) Recover(ctx context.Context, accountID int64, presented session.RefreshToken, ttl time.Duration, client Client, extendServer bool) (BrowserRecovery, error) {
	if accountID <= 0 || presented.SessionID() == "" || ttl <= 0 {
		return BrowserRecovery{}, ErrInactive
	}
	db, err := browser.store.open()
	if err != nil {
		return BrowserRecovery{}, err
	}
	now := time.Now().UTC()
	row, err := browser.active(ctx, db, accountID, presented.SessionID(), now)
	if err != nil {
		return BrowserRecovery{}, err
	}
	if !presented.Matches(row.Session.RefreshTokenHash) {
		// A peer may have committed its rotation while this read was waiting.
		return browser.predecessor(row, presented, client, time.Now().UTC())
	}
	expires := row.Session.ExpiresAt
	if projected := now.Add(ttl); projected.After(expires) {
		expires = projected
	}
	eligibleUntil := expires
	if browser.store.idle > 0 && now.Add(browser.store.idle).Before(eligibleUntil) {
		eligibleUntil = now.Add(browser.store.idle)
	}
	rotate := row.BrowserRefreshExpiresAt == nil || row.BrowserRefreshTokenHash != row.Session.RefreshTokenHash || eligibleUntil.After(*row.BrowserRefreshExpiresAt)
	if !extendServer && !rotate {
		return BrowserRecovery{Record: row.Session}, nil
	}
	changes := map[string]any{
		"last_seen_at": now, "updated_at": now, "user_agent": client.UserAgent, "ip_address": client.IPAddress,
		"expires_at": gorm.Expr("CASE WHEN expires_at > ? THEN expires_at ELSE ? END", expires, expires),
	}
	var next session.RefreshToken
	if rotate {
		next, err = session.NewRefreshToken(presented.SessionID())
		if err != nil {
			return BrowserRecovery{}, err
		}
		for column, value := range browserRotation(presented, next, eligibleUntil, now, client) {
			changes[column] = value
		}
	}
	result := browser.store.live(ctx, db, presented.SessionID(), now).Where("user_id = ? AND refresh_token_hash = ?", accountID, presented.Digest()).Updates(changes)
	if result.Error != nil {
		return BrowserRecovery{}, result.Error
	}
	if result.RowsAffected != 1 {
		current, err := browser.active(ctx, db, accountID, presented.SessionID(), time.Now().UTC())
		if err != nil {
			return BrowserRecovery{}, err
		}
		if !rotate && presented.Matches(current.Session.RefreshTokenHash) {
			return BrowserRecovery{Record: current.Session}, nil
		}
		return browser.predecessor(current, presented, client, time.Now().UTC())
	}
	row.Session.ExpiresAt, row.Session.LastSeenAt, row.Session.UpdatedAt = expires, &now, now
	row.Session.UserAgent, row.Session.IPAddress = client.UserAgent, client.IPAddress
	if rotate {
		row.Session.RefreshTokenHash, row.Session.RefreshRotatedAt = next.Digest(), &now
	}
	return BrowserRecovery{Record: row.Session, Refresh: next, BrowserExpiresAt: eligibleUntil}, nil
}

// active rejects revoked and expired rows before any browser metadata can authorize recovery.
func (browser *BrowserStore) active(ctx context.Context, db *gorm.DB, accountID int64, id string, now time.Time) (browserRecord, error) {
	return readBrowserRecord(browser.store.live(ctx, db, id, now).Where("user_id = ?", accountID))
}

// readBrowserRecord preserves operational errors while treating missing eligible sessions as a denial.
func readBrowserRecord(query *gorm.DB) (browserRecord, error) {
	var row browserRecord
	err := query.Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		err = ErrInactive
	}
	return row, err
}

// predecessor requires committed causality and the browser binding captured at rotation, not mutable activity metadata.
func (browser *BrowserStore) predecessor(row browserRecord, presented session.RefreshToken, client Client, now time.Time) (BrowserRecovery, error) {
	if row.BrowserRefreshTokenHash != row.Session.RefreshTokenHash || row.PreviousRefreshTokenHash != presented.Digest() ||
		row.PreviousRefreshValidUntil == nil || !now.Before(*row.PreviousRefreshValidUntil) ||
		row.Session.RefreshRotatedAt == nil || now.Before(*row.Session.RefreshRotatedAt) ||
		row.PreviousRefreshUserAgent != client.UserAgent || row.PreviousRefreshIPAddress != client.IPAddress {
		return BrowserRecovery{}, ErrInactive
	}
	return BrowserRecovery{Record: row.Session, Predecessor: true}, nil
}

// browserRotation commits the successor, browser expiry, and immutable immediate-predecessor evidence in one write.
func browserRotation(current, next session.RefreshToken, expires, now time.Time, client Client) map[string]any {
	return map[string]any{
		"refresh_token_hash": next.Digest(), "refresh_rotated_at": now,
		"browser_refresh_expires_at": expires, "browser_refresh_token_hash": next.Digest(),
		"previous_refresh_token_hash": current.Digest(), "previous_refresh_valid_until": now.Add(browserGraceWindow),
		"previous_refresh_user_agent": client.UserAgent, "previous_refresh_ip_address": client.IPAddress,
		"last_seen_at": now, "updated_at": now, "user_agent": client.UserAgent, "ip_address": client.IPAddress,
	}
}

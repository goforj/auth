package authapp

import (
	"context"
	"time"
)

// PasswordResetToken stores one password reset grant for a user.
//
//orm:columns
type PasswordResetToken struct {
	ID        int64      `db:"id" json:"id"`
	UserID    int64      `db:"user_id" json:"user_id"`
	TokenHash string     `db:"token_hash" json:"-"`
	ExpiresAt time.Time  `db:"expires_at" json:"expires_at"`
	UsedAt    *time.Time `db:"used_at" json:"used_at"`
	UserAgent string     `db:"user_agent" json:"user_agent"`
	IPAddress string     `db:"ip_address" json:"ip_address"`
	CreatedAt time.Time  `db:"created_at" json:"created_at"`
	UpdatedAt time.Time  `db:"updated_at" json:"updated_at"`
	User      *User      `json:"-"`
}

// TableName returns the database table name for password reset grants.
func (*PasswordResetToken) TableName() string {
	return "auth_password_resets"
}

// resetsSave inserts or updates a password reset row.
func (s *Service) resetsSave(ctx context.Context, reset *PasswordResetToken) error {
	now := time.Now().UTC()
	if reset.CreatedAt.IsZero() {
		reset.CreatedAt = now
	}
	reset.UpdatedAt = now
	return s.db.Query[PasswordResetToken]().Save(ctx, reset)
}

// resetsActiveByTokenHash loads an unused, unexpired password reset grant by token hash.
func (s *Service) resetsActiveByTokenHash(ctx context.Context, tokenHash string, now time.Time) (*PasswordResetToken, error) {
	conn := s.db.Query[PasswordResetToken]()
	reset, err := conn.
		Filter(
			PasswordResetTokens().TokenHash.Eq(tokenHash),
			PasswordResetTokens().UsedAt.IsNull(),
			PasswordResetTokens().ExpiresAt.Gt(now.UTC()),
		).
		First(ctx)
	if err != nil {
		return nil, err
	}
	return &reset, nil
}

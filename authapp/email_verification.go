package authapp

import (
	"context"
	"time"
)

// EmailVerificationToken stores one email verification grant for a user.
//
//orm:columns
type EmailVerificationToken struct {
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

// TableName returns the database table name for email verification grants.
func (*EmailVerificationToken) TableName() string {
	return "auth_email_verifications"
}

// verificationsSave inserts or updates an email verification row.
func (s *Service) verificationsSave(ctx context.Context, token *EmailVerificationToken) error {
	now := time.Now().UTC()
	if token.CreatedAt.IsZero() {
		token.CreatedAt = now
	}
	token.UpdatedAt = now
	return s.db.Query[EmailVerificationToken]().Save(ctx, token)
}

// verificationsActiveByTokenHash loads an unused, unexpired email verification grant by token hash.
func (s *Service) verificationsActiveByTokenHash(ctx context.Context, tokenHash string, now time.Time) (*EmailVerificationToken, error) {
	conn := s.db.Query[EmailVerificationToken]()
	token, err := conn.
		Filter(
			EmailVerificationTokens().TokenHash.Eq(tokenHash),
			EmailVerificationTokens().UsedAt.IsNull(),
			EmailVerificationTokens().ExpiresAt.Gt(now.UTC()),
		).
		First(ctx)
	if err != nil {
		return nil, err
	}
	return &token, nil
}

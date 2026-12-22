package authapp

import (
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

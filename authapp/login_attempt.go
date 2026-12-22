package authapp

import (
	"time"
)

// LoginAttempt tracks failed login pressure for one identifier and IP pair.
//
//orm:columns
type LoginAttempt struct {
	ID             int64      `db:"id" json:"id"`
	Scope          string     `db:"scope" json:"scope"`
	Identifier     string     `db:"identifier" json:"identifier"`
	IPAddress      string     `db:"ip_address" json:"ip_address"`
	FailedAttempts int        `db:"failed_attempts" json:"failed_attempts"`
	FirstFailedAt  time.Time  `db:"first_failed_at" json:"first_failed_at"`
	LastFailedAt   time.Time  `db:"last_failed_at" json:"last_failed_at"`
	BlockedUntil   *time.Time `db:"blocked_until" json:"blocked_until"`
	CreatedAt      time.Time  `db:"created_at" json:"created_at"`
	UpdatedAt      time.Time  `db:"updated_at" json:"updated_at"`
}

// TableName returns the database table name for login attempt records.
func (*LoginAttempt) TableName() string {
	return "auth_login_attempts"
}

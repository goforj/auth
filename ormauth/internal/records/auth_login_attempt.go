package records

import "time"

// AuthLoginAttempt maps one row of auth_login_attempts.
//
//orm:columns
type AuthLoginAttempt struct {
	ID             int64
	Scope          string
	Identifier     string
	IPAddress      string //orm:column ip_address
	FailedAttempts int
	FirstFailedAt  time.Time
	LastFailedAt   time.Time
	BlockedUntil   *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// TableName identifies the database table for generation.
func (AuthLoginAttempt) TableName() string { return "auth_login_attempts" }

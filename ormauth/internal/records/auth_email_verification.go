package records

import "time"

// AuthEmailVerification maps one row of auth_email_verifications.
//
//orm:columns
type AuthEmailVerification struct {
	ID          int64
	UserID      int64
	TokenHash   string
	ExpiresAt   time.Time
	UsedAt      *time.Time
	UserAgent   string
	IPAddress   string //orm:column ip_address
	CreatedAt   time.Time
	UpdatedAt   time.Time
	IssuedEmail string
}

// TableName identifies the database table for generation.
func (AuthEmailVerification) TableName() string { return "auth_email_verifications" }

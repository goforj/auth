package records

import "time"

// AuthPasswordReset maps one row of auth_password_resets.
//
//orm:columns
type AuthPasswordReset struct {
	ID                    int64
	UserID                int64
	TokenHash             string
	ExpiresAt             time.Time
	UsedAt                *time.Time
	UserAgent             string
	IPAddress             string //orm:column ip_address
	CreatedAt             time.Time
	UpdatedAt             time.Time
	IssuedEmail           string
	CredentialFingerprint string
}

// TableName identifies the database table for generation.
func (AuthPasswordReset) TableName() string { return "auth_password_resets" }

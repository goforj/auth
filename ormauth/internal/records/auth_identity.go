package records

import "time"

// AuthIdentity maps one row of auth_identities.
//
//orm:columns
type AuthIdentity struct {
	ID                    int64
	UserID                int64
	Provider              string
	ProviderSubject       string
	ProviderEmail         string
	ProviderEmailVerified bool
	ProviderUsername      string
	ProviderDisplayName   string
	ProviderAvatarURL     string
	LastLoginAt           *time.Time
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

// TableName identifies the database table for generation.
func (AuthIdentity) TableName() string { return "auth_identities" }

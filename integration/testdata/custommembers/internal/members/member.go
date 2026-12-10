// Package members owns the existing organization membership model and its admission workflow.
package members

import "time"

// Member is an existing Project model with required organization data and independently named credential columns.
type Member struct {
	ID             int64 `gorm:"primaryKey"`
	Handle         string
	Address        string
	Name           string
	Secret         string
	Enabled        bool
	Failures       int
	BlockedUntil   *time.Time
	VerifiedAt     *time.Time
	SignedInAt     *time.Time
	SeenAt         *time.Time
	OrganizationID int64
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// Invitation assigns organization membership from a trusted single-use proof.
type Invitation struct {
	Code           string `gorm:"primaryKey"`
	Address        string
	OrganizationID int64
	Consumed       bool
}

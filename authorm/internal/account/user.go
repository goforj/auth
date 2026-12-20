package account

import "time"

// User maps one row of users.
//
//orm:columns
type User struct {
	ID                  int64
	Username            string
	Email               string
	DisplayName         string
	AvatarURL           string
	PasswordHash        string
	Active              bool
	FailedLoginAttempts int
	EmailVerifiedAt     *time.Time
	LastLoginAt         *time.Time
	LastSeenAt          *time.Time
	LockedUntil         *time.Time
	Timezone            string
	Locale              string
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// TableName identifies the database table for generation.
func (User) TableName() string { return "users" }

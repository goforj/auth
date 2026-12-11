package users

import "time"

// User is the Project-owned account model. Add domain fields and migrations here.
type User struct {
	ID                  int64      `gorm:"column:id;primaryKey;autoIncrement" json:"id"`
	Username            string     `gorm:"column:username" json:"username"`
	Email               string     `gorm:"column:email" json:"email"`
	DisplayName         string     `gorm:"column:display_name" json:"display_name"`
	AvatarURL           string     `gorm:"column:avatar_url" json:"avatar_url"`
	PasswordHash        string     `gorm:"column:password_hash" json:"-"`
	Active              bool       `gorm:"column:active" json:"active"`
	FailedLoginAttempts int        `gorm:"column:failed_login_attempts" json:"failed_login_attempts"`
	EmailVerifiedAt     *time.Time `gorm:"column:email_verified_at" json:"email_verified_at"`
	LastLoginAt         *time.Time `gorm:"column:last_login_at" json:"last_login_at"`
	LastSeenAt          *time.Time `gorm:"column:last_seen_at" json:"last_seen_at"`
	LockedUntil         *time.Time `gorm:"column:locked_until" json:"locked_until"`
	Timezone            string     `gorm:"column:timezone" json:"timezone"`
	Locale              string     `gorm:"column:locale" json:"locale"`
	CreatedAt           time.Time  `gorm:"column:created_at" json:"created_at"`
	UpdatedAt           time.Time  `gorm:"column:updated_at" json:"updated_at"`
}

// TableName returns the database table name for users.
func (*User) TableName() string {
	return "users"
}

// Relationships returns generated relationship metadata for model tooling.
func (*User) Relationships() []string {
	return []string{}
}

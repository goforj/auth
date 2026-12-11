package users

import (
	"context"
	"strings"
	"time"

	"gorm.io/gorm"
)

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

//
// Repository
//

// Repository loads Project accounts without coupling their model to authentication interfaces.
type Repository struct{ open func() (*gorm.DB, error) }

// NewRepository retains the App's lazy connection provider and leaves lifecycle ownership with the runtime.
func NewRepository(open func() (*gorm.DB, error)) *Repository { return &Repository{open: open} }

// ByID loads the Project model for trusted domain and operator operations.
func (r *Repository) ByID(ctx context.Context, id int64) (*User, error) {
	db, err := r.open()
	if err != nil {
		return nil, err
	}
	var user User
	if err := db.WithContext(ctx).First(&user, id).Error; err != nil {
		return nil, err
	}
	return &user, nil
}

// Profile reads current eligibility and public fields without selecting credential material.
func (r *Repository) Profile(ctx context.Context, id int64) (*User, error) {
	db, err := r.open()
	if err != nil {
		return nil, err
	}
	var user User
	err = db.WithContext(ctx).Select("id, username, email, display_name, avatar_url, active, email_verified_at, last_login_at, last_seen_at, timezone, locale, created_at, updated_at").First(&user, id).Error
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// ByLogin preserves case-insensitive local account lookup while returning the Project's own model.
func (r *Repository) ByLogin(ctx context.Context, login string) (*User, error) {
	db, err := r.open()
	if err != nil {
		return nil, err
	}
	login = strings.ToLower(strings.TrimSpace(login))
	if login == "" {
		return nil, gorm.ErrRecordNotFound
	}
	var user User
	if err := db.WithContext(ctx).Where("LOWER(username) = ? OR LOWER(email) = ?", login, login).Order("id").Take(&user).Error; err != nil {
		return nil, err
	}
	return &user, nil
}

// ByEmail checks the recovery-address uniqueness rule without matching a username.
func (r *Repository) ByEmail(ctx context.Context, email string) (*User, error) {
	db, err := r.open()
	if err != nil {
		return nil, err
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return nil, gorm.ErrRecordNotFound
	}
	var user User
	if err := db.WithContext(ctx).Where("LOWER(email) = ?", email).Order("id").Take(&user).Error; err != nil {
		return nil, err
	}
	return &user, nil
}

// UpdateProfile uses the caller's transaction so profile changes commit with recovery-address invalidation.
func (r *Repository) UpdateProfile(ctx context.Context, tx *gorm.DB, id int64, displayName string, now time.Time) error {
	return tx.WithContext(ctx).Model(&User{}).Where("id = ?", id).Updates(map[string]any{"display_name": displayName, "last_seen_at": now, "updated_at": now}).Error
}

// Touch updates activity without saving a previously loaded Project model.
func (r *Repository) Touch(ctx context.Context, id int64, now time.Time) error {
	db, err := r.open()
	if err != nil {
		return err
	}
	return db.WithContext(ctx).Model(&User{}).Where("id = ?", id).Updates(map[string]any{"last_seen_at": now, "updated_at": now}).Error
}

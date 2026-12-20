// Package users owns the mock Project's organization-aware account model.
package users

import (
	"context"
	"time"

	"github.com/goforj/auth/authorm"
	"goforj.dev/orm"
)

// User carries a required organization alongside the authentication fields.
type User struct {
	ID              int64
	OrganizationID  int64
	Username        string
	Email           string
	DisplayName     string
	AvatarURL       string
	PasswordHash    string `json:"-"`
	Active          bool
	EmailVerifiedAt *time.Time
}

// TableName keeps the Project's existing schema.
func (User) TableName() string { return "users" }

// CreateAccount supplies the organization for both local and provider enrollment.
func CreateAccount(ctx context.Context, tx orm.DB, a authorm.NewAccount) (int64, error) {
	user := User{
		OrganizationID:  7,
		Username:        a.Username,
		Email:           a.Email,
		DisplayName:     a.DisplayName,
		AvatarURL:       a.AvatarURL,
		PasswordHash:    a.PasswordHash,
		Active:          a.Active,
		EmailVerifiedAt: a.EmailVerifiedAt,
	}
	if err := user.Query(tx).Insert(ctx, &user); err != nil {
		return 0, err
	}
	return user.ID, nil
}

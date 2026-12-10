// Package authgorm binds account enrollment to application-owned GORM connections and transactions.
package authgorm

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/goforj/auth"
	"gorm.io/gorm"
)

// ErrInvalidAccountID indicates that a creation callback did not return a persisted account ID.
var ErrInvalidAccountID = errors.New("auth: invalid created account ID")

// Enrollment provisions local accounts through trusted application composition.
// Public signup admission belongs to the App; this capability must not bypass it in a public handler.
type Enrollment struct {
	open      func() (*gorm.DB, error)
	passwords auth.PasswordPolicy
}

// NewEnrollment binds the App's connection provider without opening or migrating its database.
func NewEnrollment(open func() (*gorm.DB, error), passwords auth.PasswordPolicy) *Enrollment {
	return &Enrollment{open: open, passwords: passwords}
}

// CreateLocal commits the callback's account and admission writes together, returning only a committed ID.
// The callback captures typed Project data and must use tx for every participating write.
// Verification delivery or login starts after this method succeeds.
func (enrollment *Enrollment) CreateLocal(ctx context.Context, input auth.LocalCredentials, create func(context.Context, *gorm.DB, auth.NewAccount) (int64, error)) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	account, err := enrollment.passwords.PrepareLocal(input)
	if err != nil {
		return 0, err
	}
	db, err := enrollment.open()
	if err != nil {
		return 0, err
	}
	var id int64
	err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		id, err = create(ctx, tx, account)
		if err != nil {
			return err
		}
		if id <= 0 {
			return ErrInvalidAccountID
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return id, nil
}

// CreateAccount inserts prepared fields into the stock users schema using the supplied transaction.
// Projects with required domain fields supply their own callback to CreateLocal instead.
func CreateAccount(ctx context.Context, tx *gorm.DB, account auth.NewAccount) (int64, error) {
	row := enrollmentAccount{
		Username: strings.TrimSpace(account.Username), Email: strings.TrimSpace(account.Email), PasswordHash: account.PasswordHash,
		DisplayName: account.DisplayName, Active: account.Active,
	}
	if err := tx.WithContext(ctx).Create(&row).Error; err != nil {
		return 0, err
	}
	return row.ID, nil
}

// enrollmentAccount limits inserts to auth-owned fields while Projects retain their account models.
type enrollmentAccount struct {
	ID           int64 `gorm:"primaryKey;autoIncrement"`
	Username     string
	Email        string
	PasswordHash string
	DisplayName  string
	Active       bool
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// TableName preserves the stock account table without requiring an exported ORM model.
func (enrollmentAccount) TableName() string { return "users" }

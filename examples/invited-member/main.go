// Package main enrolls an invited member in an organization using an App-owned schema.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/examples/internal/demo"
	"gorm.io/gorm"
)

// member belongs to the Project and includes the organization required by its signup workflow.
type member struct {
	ID             int64
	Email          string `gorm:"unique;not null"`
	PasswordHash   string `gorm:"not null" json:"-"`
	OrganizationID int64  `gorm:"not null"`
}

// invitation fixes the recipient and organization before the member submits the form.
type invitation struct {
	ID             int64
	Digest         []byte `gorm:"unique;not null"`
	Email          string
	OrganizationID int64
	ExpiresAt      time.Time
	UsedAt         *time.Time
}

// main runs the enrollment in a temporary SQLite database.
func main() { demo.Run(run) }

// run creates an invitation and submits its proof alongside the member's credentials.
func run(ctx context.Context, db *gorm.DB) error {
	if err := db.AutoMigrate(&member{}, &invitation{}); err != nil {
		return err
	}
	var proof invitationCode
	if _, err := rand.Read(proof[:]); err != nil {
		return err
	}
	digest := sha256.Sum256(proof[:])
	invite := invitation{Digest: digest[:], Email: "lee@example.test", OrganizationID: 42, ExpiresAt: time.Now().UTC().Add(time.Hour)}
	if err := db.Create(&invite).Error; err != nil {
		return err
	}
	open := func() (*gorm.DB, error) { return db, nil }
	// example:enroll
	enrollment := authgorm.NewEnrollment(open, auth.PasswordPolicy{MinLength: 12})
	credentials := auth.LocalCredentials{Email: invite.Email, Password: "example-only password"}
	id, err := enrollment.CreateLocal(ctx, credentials, proof.createMember)
	if err != nil {
		return err
	}
	// example:end-enroll
	var created member
	if err := db.First(&created, id).Error; err != nil {
		return err
	}
	fmt.Printf("Member %d belongs to organization %d\n", created.ID, created.OrganizationID)
	// Member 1 belongs to organization 42
	return nil
}

// invitationCode is the proof supplied by the invited member.
type invitationCode [32]byte

// createMember claims the invitation and writes the organization on the same transaction.
func (proof invitationCode) createMember(ctx context.Context, tx *gorm.DB, account auth.NewAccount) (int64, error) {
	organizationID, err := claimInvitation(ctx, tx, proof, account.Email)
	if err != nil {
		return 0, err
	}
	row := member{Email: account.Email, PasswordHash: account.PasswordHash, OrganizationID: organizationID}
	err = tx.Create(&row).Error
	return row.ID, err
}

// claimInvitation checks the recipient and consumes the proof in the same transaction as the insert.
func claimInvitation(ctx context.Context, tx *gorm.DB, proof [32]byte, email string) (int64, error) {
	digest := sha256.Sum256(proof[:])
	now := time.Now().UTC()
	invites := tx.WithContext(ctx).Model(&invitation{})
	result := invites.Where("digest = ? AND email = ? AND used_at IS NULL AND expires_at > ?", digest[:], email, now).Update("used_at", now)
	if result.Error != nil {
		return 0, result.Error
	}
	if result.RowsAffected != 1 {
		return 0, errors.New("invitation unavailable")
	}
	var claimed invitation
	err := tx.Select("organization_id").Where("digest = ?", digest[:]).Take(&claimed).Error
	return claimed.OrganizationID, err
}

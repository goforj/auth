package members

import (
	"context"
	"errors"
	"net/http"

	"example.com/custommembers/internal/auth"
	"example.com/custommembers/internal/resources/database"
	authcore "github.com/goforj/auth"
	"github.com/goforj/web"
	"gorm.io/gorm"
)

// Controller owns invitation admission and a domain endpoint alongside the normal auth routes.
type Controller struct {
	open func() (*gorm.DB, error)
	auth *auth.Service
}

// NewController binds the same App connection used by account authentication.
func NewController(connections *database.Connections, service *auth.Service) *Controller {
	return &Controller{open: connections.Default, auth: service}
}

// Routes keeps the Project's admission proof outside the public signup input.
func (c *Controller) Routes() []web.Route {
	return []web.Route{web.NewRoute(http.MethodPost, "/members/enroll", c.Enroll), web.NewRoute(http.MethodGet, "/members/self", c.Self, c.auth.RequireAuth)}
}

// Enroll consumes typed invitation data and inserts the required organization in one transaction.
func (c *Controller) Enroll(r web.Context) error {
	var input struct {
		InviteCode string `json:"invite_code"`
		Username   string `json:"username"`
		Email      string `json:"email"`
		Password   string `json:"password"`
	}
	if err := r.Bind(&input); err != nil {
		return r.JSON(http.StatusBadRequest, map[string]any{"ok": false})
	}
	id, err := c.auth.EnrollLocal(r.Context(), authcore.LocalCredentials{Username: input.Username, Email: input.Email, Password: input.Password, Active: true}, func(ctx context.Context, tx *gorm.DB, account authcore.NewAccount) (int64, error) {
		claim := tx.WithContext(ctx).Model(&Invitation{}).Where("code = ? AND consumed = ?", input.InviteCode, false).Update("consumed", true)
		if claim.Error != nil {
			return 0, claim.Error
		}
		if claim.RowsAffected != 1 {
			return 0, errors.New("invitation unavailable")
		}
		var invite Invitation
		if err := tx.WithContext(ctx).First(&invite, "code = ?", input.InviteCode).Error; err != nil {
			return 0, err
		}
		if invite.Address != account.Email {
			return 0, errors.New("invitation address mismatch")
		}
		return createMember(ctx, tx, invite.OrganizationID, account)
	})
	if err != nil {
		return r.JSON(http.StatusConflict, map[string]any{"ok": false, "error": "enrollment denied"})
	}
	return r.JSON(http.StatusCreated, map[string]any{"ok": true, "id": id})
}

// Self reads the Project model using the standard authenticated principal and deliberately exposes its organization.
func (c *Controller) Self(r web.Context) error {
	principal, ok := authcore.FromContext(r.Context())
	if !ok {
		return r.JSON(http.StatusUnauthorized, map[string]any{"ok": false})
	}
	db, err := c.open()
	if err != nil {
		return err
	}
	var member Member
	if err := db.WithContext(r.Context()).First(&member, principal.AccountID).Error; err != nil {
		return err
	}
	return r.JSON(http.StatusOK, map[string]any{"id": member.ID, "organization_id": member.OrganizationID, "name": member.Name})
}

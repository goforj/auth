package authapp

import (
	"context"
	"strings"
	"time"

	"goforj.dev/str/v3"
)

// AuthIdentity is the provider linkage record for one external identity.
//
//orm:columns
type AuthIdentity struct {
	ID                    int64      `db:"id" json:"id"`
	UserID                int64      `db:"user_id" json:"user_id"`
	Provider              string     `db:"provider" json:"provider"`
	ProviderSubject       string     `db:"provider_subject" json:"provider_subject"`
	ProviderEmail         string     `db:"provider_email" json:"provider_email"`
	ProviderEmailVerified bool       `db:"provider_email_verified" json:"provider_email_verified"`
	ProviderUsername      string     `db:"provider_username" json:"provider_username"`
	ProviderDisplayName   string     `db:"provider_display_name" json:"provider_display_name"`
	ProviderAvatarURL     string     `db:"provider_avatar_url" json:"provider_avatar_url"`
	LastLoginAt           *time.Time `db:"last_login_at" json:"last_login_at"`
	CreatedAt             time.Time  `db:"created_at" json:"created_at"`
	UpdatedAt             time.Time  `db:"updated_at" json:"updated_at"`
	User                  *User      `json:"-"`
}

// TableName returns the database table name for auth identities.
func (*AuthIdentity) TableName() string {
	return "auth_identities"
}

// ProviderIdentity is the normalized identity payload returned by an OAuth provider.
type ProviderIdentity struct {
	Provider       string
	Subject        string
	Email          string
	EmailVerified  bool
	Username       string
	DisplayName    string
	AvatarURL      string
	AccessToken    string
	RefreshToken   string
	RawProfileJSON string
}

// OAuthCallback is the provider callback input needed to resolve a provider identity.
type OAuthCallback struct {
	Code         string
	State        string
	RedirectURI  string
	CodeVerifier string
	Nonce        string
}

// identitiesByProviderSubject loads one identity by provider and provider subject.
func (s *Service) identitiesByProviderSubject(ctx context.Context, provider, subject string) (*AuthIdentity, error) {
	conn := s.db.Query[AuthIdentity]()
	identity, err := conn.
		Filter(
			AuthIdentities().Provider.Eq(str.Of(provider).ToLower().TrimSpace().String()),
			AuthIdentities().ProviderSubject.Eq(strings.TrimSpace(subject)),
		).
		First(ctx)
	if err != nil {
		return nil, err
	}
	return &identity, nil
}

// identitiesByUserID lists identities linked to one user.
func (s *Service) identitiesByUserID(ctx context.Context, userID int64) ([]AuthIdentity, error) {
	conn := s.db.Query[AuthIdentity]()
	identities, err := conn.
		Filter(AuthIdentities().UserID.Eq(userID)).
		OrderBy("provider").OrderBy("created_at").
		All(ctx)
	if err != nil {
		return nil, err
	}
	return identities, nil
}

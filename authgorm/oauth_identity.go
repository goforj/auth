package authgorm

import (
	"context"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/oauthflow"
)

// OAuthIdentity maps the existing provider-subject linkage without persisting provider credentials.
// UserID is the Project's account ID; Provider and ProviderSubject form the immutable external key.
type OAuthIdentity struct {
	ID                    int64 `gorm:"primaryKey"`
	UserID                int64
	Provider              string `gorm:"uniqueIndex:idx_auth_identities_provider_subject"`
	ProviderSubject       string `gorm:"uniqueIndex:idx_auth_identities_provider_subject"`
	ProviderEmail         string
	ProviderEmailVerified bool
	ProviderUsername      string
	ProviderDisplayName   string
	ProviderAvatarURL     string
	LastLoginAt           *time.Time
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

// TableName retains the existing identity schema and its unique provider-subject constraint.
func (OAuthIdentity) TableName() string { return "auth_identities" }

// Complete consumes the bound callback before resolving the provider and committing the local login.
func (f *OAuth) Complete(ctx context.Context, p oauth.Provider, in OAuthCompleteInput) (OAuthResult, error) {
	r, err := f.flow().Complete(ctx, p, oauthflow.CompleteInput(in))
	return legacyResult(r), err
}

// legacyResult preserves the GORM model type and the original browser API.
func legacyResult(r oauthflow.Result) OAuthResult {
	return OAuthResult{AccountID: r.AccountID, Identity: OAuthIdentity(r.Identity), Login: r.Login, RedirectTo: r.RedirectTo, Linked: r.Linked, Created: r.Created}
}

// legacyIdentities retains the Project table mapping on each returned identity.
func legacyIdentities(rows []oauthflow.Identity) []OAuthIdentity {
	if rows == nil {
		return nil
	}
	out := make([]OAuthIdentity, len(rows))
	for i, row := range rows {
		out[i] = OAuthIdentity(row)
	}
	return out
}

// Identities requires a current account and owned session.
func (f *OAuth) Identities(ctx context.Context, p auth.Principal) ([]OAuthIdentity, error) {
	rows, err := f.flow().Identities(ctx, p)
	return legacyIdentities(rows), err
}

// Unlink removes a provider only if another usable method remains.
func (f *OAuth) Unlink(ctx context.Context, p auth.Principal, provider, subject string) error {
	return f.flow().Unlink(ctx, p, provider, subject)
}

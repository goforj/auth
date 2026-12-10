package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"

	"example.com/custommembers/internal/auth"
	"example.com/custommembers/internal/members"
	"example.com/custommembers/internal/resources/database"
	"example.com/custommembers/internal/resources/mail"
)

// NewAuthService preserves the existing members model and selects this App's invitation-only admission.
func NewAuthService(connections *database.Connections, dependencies auth.ServiceDependencies, mail *mail.Manager) (*auth.Service, error) {
	providers, err := auth.NewOAuthProvidersWith(fixtureProvider{})
	if err != nil {
		return nil, err
	}
	providers.Policy = dependencies.Providers.Policy
	dependencies.Providers = providers
	// example:member-bindings
	bindings := members.BindAccounts(connections.Default)
	bindings.AllowSignup = false
	return auth.NewServiceWithBindings(bindings, dependencies, brandedDelivery{}), nil
	// example:end-member-bindings
}

// fixtureProvider exercises ordinary browser OAuth routes without contacting an external provider.
type fixtureProvider struct{}

// Name gives the fixture a stable provider identity.
func (fixtureProvider) Name() string { return "fixture" }

// Enabled keeps provider availability separate from this App's signup admission.
func (fixtureProvider) Enabled() bool { return true }

// AuthCodeURL returns directly to the trusted configured callback with the issued browser state.
func (fixtureProvider) AuthCodeURL(state *auth.OAuthStateToken, redirectURI string) (string, error) {
	target, err := url.Parse(redirectURI)
	if err != nil {
		return "", err
	}
	query := target.Query()
	query.Set("state", state.State)
	query.Set("code", "fixture-code")
	target.RawQuery = query.Encode()
	return target.String(), nil
}

// ResolveIdentity supplies a fixed provider subject that requires explicit linking to the local member.
func (fixtureProvider) ResolveIdentity(_ context.Context, callback auth.OAuthCallback) (auth.ProviderIdentity, error) {
	if callback.Code != "fixture-code" {
		return auth.ProviderIdentity{}, errors.New("invalid fixture callback")
	}
	return auth.ProviderIdentity{Provider: "fixture", Subject: "member-provider-subject", Email: "provider@example.test", Username: "provider-member", DisplayName: "Provider Member"}, nil
}

// brandedDelivery records a Project-branded message after the recovery grant commits.
type brandedDelivery struct{}

// SendPasswordReset applies the App's recovery brand independently of authentication storage.
func (brandedDelivery) SendPasswordReset(_ context.Context, payload auth.PasswordResetDelivery) error {
	return writeDelivery("Orbit password recovery", payload.User.Email, payload.RawToken)
}

// SendEmailVerification applies the App's address-verification brand.
func (brandedDelivery) SendEmailVerification(_ context.Context, payload auth.EmailVerificationDelivery) error {
	return writeDelivery("Orbit address verification", payload.User.Email, payload.RawToken)
}

// writeDelivery stores only this disposable fixture's synthetic message data in its private temporary outbox.
func writeDelivery(subject, recipient, token string) error {
	file, err := os.OpenFile(os.Getenv("MEMBERS_DELIVERY_OUTBOX"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	return json.NewEncoder(file).Encode(map[string]string{"subject": subject, "recipient": recipient, "token": token})
}

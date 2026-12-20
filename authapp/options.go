// Package authapp connects GoForj web routes, operator commands and mail
// delivery to the native authentication store. Applications own migrations,
// routing, provider selection and any additional account fields.
package authapp

import (
	"context"
	"errors"
	"time"

	"github.com/goforj/auth/ormauth"
	"goforj.dev/orm"
	"goforj.dev/web"
)

// Options binds authentication to one App. Dialect must match the injected database.
type Options struct {
	Dialect orm.Dialect
	// Metrics receives stable flow labels without credentials or account data.
	Metrics Metrics
	// CreateAccount runs inside the existing transaction for all signup paths.
	// Leave it unset for the stock users table.
	CreateAccount func(context.Context, orm.DB, ormauth.NewAccount) (int64, error)
	// Profile handles the protected account page using the public profile.
	Profile func(web.Context, TokenUser) error
	// AppID and CallbackURI override APP_NAME and APP_URL for multi-App deployments.
	AppID       string
	CallbackURI func(string) string
}

// Metrics matches the generated GoForj metrics manager.
type Metrics interface {
	AuthEnabled() bool
	RecordAuthFlow(flow, status, reason, provider string, duration time.Duration)
}

// observe avoids clock reads when metrics are disabled.
func (s *Service) observe(flow, provider string, result *error) func() {
	m := s.options.Metrics
	if m == nil || !m.AuthEnabled() {
		return func() {}
	}
	start := time.Now()
	return func() {
		status, reason := outcome(*result)
		m.RecordAuthFlow(flow, status, reason, provider, time.Since(start))
	}
}

// outcome keeps provider and database error messages out of metric labels.
func outcome(err error) (string, string) {
	switch {
	case err == nil:
		return "succeeded", "na"
	case errors.Is(err, ErrRateLimited):
		return "rate_limited", "rate_limited"
	case errors.Is(err, ErrAccountLocked):
		return "locked", "account_locked"
	case errors.Is(err, ErrInvalidCredentials):
		return "invalid", "invalid_credentials"
	case errors.Is(err, ErrUnauthorized):
		return "unauthorized", "invalid_session"
	case errors.Is(err, ErrProviderDisabled):
		return "not_found", "provider_unavailable"
	case errors.Is(err, ErrInvalidOAuthState):
		return "unauthorized", "invalid_state"
	case errors.Is(err, ErrIdentityLinkRequired):
		return "conflict", "identity_link_required"
	case errors.Is(err, ErrWeakPassword):
		return "invalid", "weak_password"
	case errors.Is(err, ErrInvalidPasswordResetToken), errors.Is(err, ErrInvalidEmailVerificationToken):
		return "invalid", "invalid_token"
	default:
		return "failed", "internal_error"
	}
}

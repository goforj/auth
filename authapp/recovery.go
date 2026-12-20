package authapp

import (
	"context"
	"errors"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/ormauth"
)

// grantMail preserves the app's branded delivery contract and the committed recipient.
type grantMail struct{ service *Service }

// recipient avoids sending an older link to an address entered after issuance.
func (m grantMail) recipient(ctx context.Context, id int64, address string) (*User, error) {
	user, err := m.service.db.Primary().Query[User]().ByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if user.Email != address || !user.Active {
		return nil, auth.ErrInvalidGrant
	}
	return &user, nil
}

// SendPasswordReset converts committed reset data to the mail template's fields.
func (m grantMail) SendPasswordReset(ctx context.Context, d auth.PasswordResetDelivery) error {
	user, err := m.recipient(ctx, d.AccountID, d.Recipient)
	if err != nil {
		return err
	}
	return m.service.delivery.SendPasswordReset(ctx, PasswordResetDelivery{
		User:      user,
		RawToken:  d.Token.Encode(),
		ExpiresAt: d.ExpiresAt.UTC().Format(time.RFC3339),
		UserAgent: d.Client.UserAgent,
		IPAddress: d.Client.IPAddress,
	})
}

// SendEmailVerification converts committed address verification data to the app's fields.
func (m grantMail) SendEmailVerification(ctx context.Context, d auth.EmailVerificationDelivery) error {
	user, err := m.recipient(ctx, d.AccountID, d.Recipient)
	if err != nil {
		return err
	}
	return m.service.delivery.SendEmailVerification(ctx, EmailVerificationDelivery{
		User:      user,
		RawToken:  d.Token.Encode(),
		ExpiresAt: d.ExpiresAt.UTC().Format(time.RFC3339),
		UserAgent: d.Client.UserAgent,
		IPAddress: d.Client.IPAddress,
	})
}

// grants gives each operation its own exposure policy and optional committed account result.
func (s *Service) grants(expose bool, verified *int64) *auth.Grants {
	store := s.store().Grants().OnChange(func(ctx context.Context, change ormauth.GrantChange) {
		if verified != nil {
			*verified = change.AccountID
		}
		if s.cache == nil {
			return
		}
		keys := []string{
			cacheUserKey(change.AccountID),
			cacheUserProfileKey(change.AccountID),
			cacheUserSecurityKey(change.AccountID),
		}
		for _, sid := range change.RevokedSessionIDs {
			keys = append(keys, cacheSessionKey(sid))
		}
		_ = s.cache.DeleteMany(ctx, keys...)
	})
	return auth.NewGrants(store, s.passwordPolicy(), grantMail{s}, auth.GrantOptions{
		ResetTTL:        s.passwordResetTTL(),
		VerificationTTL: s.emailVerificationTTL(),
		ExposeTokens:    expose,
	})
}

// RequestPasswordReset preserves the application's local preview setting.
func (s *Service) RequestPasswordReset(ctx context.Context, login, userAgent, ipAddress string) (_ string, outErr error) {
	defer s.observe("password_reset_request", "na", &outErr)()
	result, err := s.grants(exposePasswordResetToken(), nil).RequestPasswordReset(ctx, login, auth.GrantClient{
		UserAgent: userAgent,
		IPAddress: normalizeIPAddress(ipAddress),
	})
	return grantResult(result, err)
}

// grantResult keeps delivery failures out of successful local previews.
func grantResult(result auth.GrantRequestResult, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if result.DeliveryError != nil {
		return "", result.DeliveryError
	}
	return result.Token, nil
}

// issueEmailVerification shares issuance between registration and resend.
func (s *Service) issueEmailVerification(ctx context.Context, user *User, userAgent, ipAddress string) (string, error) {
	return grantResult(s.grants(exposeEmailVerificationToken(), nil).RequestEmailVerification(ctx, user.ID, auth.GrantClient{
		UserAgent: userAgent,
		IPAddress: normalizeIPAddress(ipAddress),
	}))
}

// ResetPassword keeps the controller's existing error contract.
func (s *Service) ResetPassword(ctx context.Context, token, newPassword string) (outErr error) {
	defer s.observe("password_reset_confirm", "na", &outErr)()
	err := s.grants(false, nil).ResetPassword(ctx, token, newPassword)
	if errors.Is(err, auth.ErrInvalidGrant) {
		return ErrInvalidPasswordResetToken
	}
	return err
}

// VerifyEmail loads the app profile only after verification commits.
func (s *Service) VerifyEmail(ctx context.Context, token string) (_ *User, outErr error) {
	defer s.observe("email_verification_confirm", "na", &outErr)()
	var id int64
	err := s.grants(false, &id).VerifyEmail(ctx, token)
	if errors.Is(err, auth.ErrInvalidGrant) {
		return nil, ErrInvalidEmailVerificationToken
	}
	if err != nil {
		return nil, err
	}
	return s.usersByIDFresh(ctx, id)
}

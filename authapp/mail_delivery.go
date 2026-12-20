package authapp

import (
	"context"
	"strings"

	"goforj.dev/mail"
)

// Mailers selects the default mailer from the application.
type Mailers interface {
	Default() *mail.Mailer
}

// AuthDelivery sends auth-owned notifications through the configured mail manager.
type AuthDelivery struct {
	mail Mailers
}

// NewAuthDelivery creates the mail-backed auth delivery implementation.
func NewAuthDelivery(mail Mailers) Delivery {
	return &AuthDelivery{mail: mail}
}

// SendPasswordReset sends the password reset email.
func (d *AuthDelivery) SendPasswordReset(ctx context.Context, payload PasswordResetDelivery) error {
	subject, textBody, htmlBody := PasswordResetMessage(payload)
	return d.mail.Default().
		Message().
		To(payload.User.Email, authDeliveryName(payload.User)).
		Subject(subject).
		Text(textBody).
		HTML(htmlBody).
		Send(ctx)
}

// SendEmailVerification sends the email verification email.
func (d *AuthDelivery) SendEmailVerification(ctx context.Context, payload EmailVerificationDelivery) error {
	subject, textBody, htmlBody := EmailVerificationMessage(payload)
	return d.mail.Default().
		Message().
		To(payload.User.Email, authDeliveryName(payload.User)).
		Subject(subject).
		Text(textBody).
		HTML(htmlBody).
		Send(ctx)
}

// authDeliveryName supplies a recipient label for the mail driver.
func authDeliveryName(user *User) string {
	if user == nil {
		return ""
	}
	if strings.TrimSpace(user.DisplayName) != "" {
		return user.DisplayName
	}
	return user.Username
}

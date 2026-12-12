package oauthflow

import (
	"context"
	"time"

	"github.com/goforj/auth/oauth"
)

// Account is the authoritative account state used for provider sign-in and linking.
// HasLocalPassword must exclude placeholder or deliberately unusable provider-account hashes.
type Account struct {
	ID               int64
	Username         string
	Email            string
	Active           bool
	HasLocalPassword bool
}

// Accounts binds provider account operations to a Project's account schema.
// Every method must use the supplied transaction. Lock must acquire the same account write
// lock as local login and recovery. Create must atomically write required Project fields and
// admission records using that transaction, returning only a persisted account ID.
// Lock and ByEmail return auth.ErrAccountNotFound for a missing account.
// Provider calls, delivery, and other external effects belong outside these methods.
type Accounts interface {
	// Lock reserves the account write and reads current eligibility and local sign-in availability.
	Lock(context.Context, int64) (Account, error)
	// ByEmail reports an address collision without establishing ownership of that account.
	ByEmail(context.Context, string) (Account, error)
	// Create participates in the caller's transaction, including Project-owned admission writes.
	Create(context.Context, oauth.Identity, time.Time) (Account, error)
	// RecordLogin updates authentication activity without replacing Project profile fields.
	RecordLogin(context.Context, int64, time.Time) error
	// VerifyEmail conditionally marks only the exact current account address verified.
	VerifyEmail(context.Context, int64, string, time.Time) error
}

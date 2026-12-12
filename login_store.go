package auth

import (
	"context"
	"time"

	"github.com/goforj/auth/session"
)

// LoginAccounts maps a Project's credential columns to the login workflow.
type LoginAccounts interface {
	// ByLogin returns ErrAccountNotFound only for a missing login.
	ByLogin(context.Context, string) (Credential, error)
	// RecordFailure increments under the account lock and reports whether the account is blocked.
	RecordFailure(context.Context, int64, LoginPolicy, time.Time) (bool, error)
	// CompleteLogin locks the account and rejects changed credentials, locks and disabled users.
	CompleteLogin(context.Context, Credential, time.Time) (bool, error)
}

// LoginStore reads outside a transaction before the potentially expensive password comparison.
type LoginStore interface {
	// ByLogin observes a credential without acquiring a long-lived lock.
	ByLogin(context.Context, string) (Credential, error)
	// BlockedUntil returns zero for an unblocked login and address.
	BlockedUntil(context.Context, string, string) (time.Time, error)
	// WithinLogin runs work once and reports success only after commit. A callback error rolls back.
	WithinLogin(context.Context, func(LoginTx) error) error
}

// LoginTx binds all writes for one attempt to the same transaction.
type LoginTx interface {
	LoginAccounts
	// LockAttempt creates or locks the normalized login and IP tracker until commit.
	LockAttempt(context.Context, string, string, time.Time) (Attempt, error)
	// SaveAttempt updates only the locked tracker.
	SaveAttempt(context.Context, Attempt) error
	// ClearAttempt removes the tracker after successful login.
	ClearAttempt(context.Context, string, string) error
	// InsertSession persists the digest and initial browser metadata, never the bearer secret.
	InsertSession(context.Context, LoginSession) error
}

// Attempt tracks a single normalized identifier and client address.
type Attempt struct {
	Identifier, IPAddress       string
	FailedAttempts              int
	FirstFailedAt, LastFailedAt time.Time
	BlockedUntil                *time.Time
}

// LoginSession contains the storage projection for a new session.
type LoginSession struct {
	Principal
	Digest               string `json:"-"`
	CreatedAt, ExpiresAt time.Time
	AbsoluteExpiresAt    time.Time
	IdleTimeout          time.Duration
	Client               session.Client
}

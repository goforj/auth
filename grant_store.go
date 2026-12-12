package auth

import (
	"context"
	"time"
)

// GrantAccount holds the authoritative recovery state for one account.
type GrantAccount struct {
	ID              int64
	Email           string
	PasswordHash    string `json:"-"`
	Active          bool
	EmailVerifiedAt *time.Time
}

// GrantAccounts maps recovery operations to Project fields. Missing accounts return ErrAccountNotFound.
type GrantAccounts interface {
	ByLogin(context.Context, string) (GrantAccount, error)
	// Lock serializes all credential and address changes with login before any grant or session write.
	Lock(context.Context, int64) (GrantAccount, error)
	SetPassword(context.Context, int64, string, time.Time) error
	SetEmail(context.Context, int64, string, time.Time) error
	VerifyEmail(context.Context, int64, string, time.Time) error
}

// GrantKind separates password resets and email verification even when their digests match.
type GrantKind bool

const (
	// PasswordReset identifies a single-use credential replacement.
	PasswordReset GrantKind = true
	// EmailVerification identifies a single-use proof of address ownership.
	EmailVerification GrantKind = false
)

// Grant contains only persisted fields. The bearer secret stays with the delivery callback.
type Grant struct {
	ID, UserID            int64
	TokenHash             string `json:"-"`
	IssuedEmail           string
	CredentialFingerprint string `json:"-"`
	ExpiresAt, CreatedAt  time.Time
	UserAgent, IPAddress  string
}

// GrantStore separates preflight lookups from transactional recovery writes.
type GrantStore interface {
	ByLogin(context.Context, string) (GrantAccount, error)
	// FindGrant returns ErrInvalidGrant for absent, used or expired digests.
	FindGrant(context.Context, GrantKind, string, time.Time) (Grant, error)
	// WithinGrants runs work once and returns nil only after commit.
	WithinGrants(context.Context, func(GrantTx) error) error
}

// GrantTx binds every participating account, grant and session operation to one transaction.
type GrantTx interface {
	GrantAccounts
	RecentGrant(kind GrantKind, id int64, since, now time.Time) (bool, error)
	InvalidateGrants(kind GrantKind, id int64, now time.Time) error
	InsertGrant(GrantKind, Grant) error
	// ClaimGrant must atomically check identity, digest, bindings, expiry and single use.
	ClaimGrant(GrantKind, Grant, time.Time) error
	OwnsSession(id int64, sid string, now time.Time) (bool, error)
	// RevokeSessions revokes all sessions when keep is empty.
	RevokeSessions(id int64, keep string, now time.Time) error
}

// String prevents diagnostic output from exposing stored credentials and addresses.
func (GrantAccount) String() string { return "[redacted grant account]" }

// GoString applies the same protection to Go-syntax formatting.
func (a GrantAccount) GoString() string { return a.String() }

// String keeps grant digests and recovery addresses out of logs.
func (Grant) String() string { return "[redacted grant]" }

// GoString applies the same protection to Go-syntax formatting.
func (g Grant) GoString() string { return g.String() }

package auth

import "context"

// Accounts binds login operations and the credential-free owner lookup to one Project schema.
// Login-only implementations can still implement LoginAccounts independently.
type Accounts interface {
	LoginAccounts
	// SessionOwner returns ErrAccountNotFound for missing or ineligible accounts.
	// When lock is true, reserve the account in the supplied transaction until commit.
	SessionOwner(ctx context.Context, id int64, lock bool) (SessionOwner, error)
}

// SessionOwner identifies the currently eligible account without exposing its credentials.
type SessionOwner struct {
	ID       int64
	Username string
}

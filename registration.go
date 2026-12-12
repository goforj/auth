package auth

import (
	"context"
	"errors"
)

// ErrInvalidAccountID rejects a registration that did not return a persisted account ID.
var ErrInvalidAccountID = errors.New("auth: invalid created account ID")

// Enrollment keeps signup admission and Project fields in a typed transaction callback.
type Enrollment[Tx any] struct {
	within func(context.Context, func(Tx) error) error
	policy PasswordPolicy
	codec  Passwords
}

// NewEnrollment requires a transaction runner that rolls back on error and reports commit failures.
func NewEnrollment[Tx any](within func(context.Context, func(Tx) error) error, policy PasswordPolicy) Enrollment[Tx] {
	return Enrollment[Tx]{within, policy, Bcrypt{}}
}

// WithPasswords uses the same encoding as password login.
func (e Enrollment[Tx]) WithPasswords(codec Passwords) Enrollment[Tx] {
	e.codec = codec
	return e
}

// CreateLocal hashes before opening the transaction and returns only a committed account ID.
func (e Enrollment[Tx]) CreateLocal(ctx context.Context, input LocalCredentials, create func(context.Context, Tx, NewAccount) (int64, error)) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	account, err := e.policy.prepare(input, e.codec)
	if err != nil {
		return 0, err
	}
	var id int64
	err = e.within(ctx, func(tx Tx) error {
		created, err := create(ctx, tx, account)
		if err != nil {
			return err
		}
		if created <= 0 {
			return ErrInvalidAccountID
		}
		id = created
		return nil
	})
	if err != nil {
		return 0, err
	}
	return id, nil
}

// Package owners shares the eligibility checks applied by the database adapters.
package owners

import (
	"context"
	"errors"
	"time"

	"github.com/goforj/auth"
)

// Lookup distinguishes storage errors from missing, suspended or mismatched accounts.
func Lookup(ctx context.Context, accounts auth.Accounts, id int64, lock bool) (auth.SessionOwner, error) {
	owner, err := accounts.SessionOwner(ctx, id, lock)
	if errors.Is(err, auth.ErrAccountNotFound) {
		return auth.SessionOwner{}, auth.ErrBrowserUnauthorized
	}
	if err != nil {
		return auth.SessionOwner{}, err
	}
	if id <= 0 || owner.ID != id {
		return auth.SessionOwner{}, auth.ErrBrowserUnauthorized
	}
	return owner, nil
}

// Eligible narrows a locked account using the Project directory when one was configured.
// An inactive account stays inactive even if a custom directory would accept it.
func Eligible(ctx context.Context, directory auth.Accounts, id int64, active bool) (bool, error) {
	if !active || directory == nil {
		return active, nil
	}
	_, err := Lookup(ctx, directory, id, true)
	if errors.Is(err, auth.ErrBrowserUnauthorized) {
		return false, nil
	}
	return err == nil, err
}

// Guard applies the same eligibility rule before committing account activity and session creation.
type Guard struct{ auth.Accounts }

// CompleteLogin requires both the credential guard and current Project eligibility.
// Return an error on rejection to roll back writes already made by the decorated binding.
func (g Guard) CompleteLogin(ctx context.Context, c auth.Credential, now time.Time) (bool, error) {
	matched, err := g.Accounts.CompleteLogin(ctx, c, now)
	if err != nil || !matched {
		return matched, err
	}
	owner, err := Lookup(ctx, g.Accounts, c.ID, true)
	if errors.Is(err, auth.ErrBrowserUnauthorized) {
		return false, auth.ErrInvalidCredentials
	}
	if err != nil {
		return false, err
	}
	if owner.Username != c.Username {
		return false, auth.ErrInvalidCredentials
	}
	return true, nil
}

// CheckRotation rejects late writes before commit, including attempts to extend a fixed session.
func CheckRotation(a auth.ActiveSession, deadline, now time.Time) error {
	if !a.ExpiresAt.After(now) || !deadline.After(now) {
		return auth.ErrBrowserUnauthorized
	}
	if a.AbsoluteExpiresAt != nil && (a.ExpiresAt.After(*a.AbsoluteExpiresAt) || deadline.After(*a.AbsoluteExpiresAt)) {
		return auth.ErrBrowserUnauthorized
	}
	if a.IdleTimeout == 0 && deadline.Equal(a.ExpiresAt) {
		return nil
	}
	if a.IdleTimeout <= 0 || a.AbsoluteExpiresAt == nil || deadline.After(now.Add(a.IdleTimeout)) {
		return auth.ErrBrowserUnauthorized
	}
	return nil
}

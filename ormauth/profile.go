package ormauth

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/internal/owners"
	"github.com/goforj/auth/ormauth/internal/account"
	"github.com/goforj/auth/session"
)

// UpdateProfile changes the stock profile and retires links for the previous address atomically.
func (s Store) UpdateProfile(ctx context.Context, id int64, name, email string) error {
	name = strings.TrimSpace(name)
	email = strings.TrimSpace(email)
	if name == "" || email == "" {
		return errors.New("display_name and email are required")
	}
	return s.within(ctx, func(tx Store) error {
		grants := grantTx{GrantStore: tx.Grants(), ctx: ctx}
		user, err := grants.Lock(ctx, id)
		if err != nil {
			return err
		}
		if !user.Active {
			return auth.ErrBrowserUnauthorized
		}
		now := time.Now().UTC()
		if user.Email != email {
			match, err := tx.lookup(ctx, strings.ToLower(email), true)
			if err == nil && match.ID != id {
				return auth.ErrEmailTaken
			}
			if err != nil && !errors.Is(err, auth.ErrAccountNotFound) {
				return err
			}
			if !strings.EqualFold(user.Email, email) {
				if err := grants.SetEmail(ctx, id, email, now); err != nil {
					return err
				}
			} else {
				if err := tx.db.Query[account.User]().UpdateByID(ctx, id, map[string]any{"email": email}); err != nil {
					return err
				}
			}
			for _, kind := range []auth.GrantKind{auth.PasswordReset, auth.EmailVerification} {
				if err := grants.InvalidateGrants(kind, id, now); err != nil {
					return err
				}
			}
		}
		return tx.db.Query[account.User]().UpdateByID(ctx, id, map[string]any{
			"display_name": name,
			"last_seen_at": now,
			"updated_at":   now,
		})
	})
}

// Register creates an approved local account and its first session together.
// Use Store.CreateLocal followed by RequestEmailVerification when signup requires email proof.
func (b *Browser) Register(ctx context.Context, policy auth.PasswordPolicy, input auth.LocalCredentials, remember bool, client session.Client) (int64, session.TokenPair, error) {
	if !input.Active || input.Password == "" || strings.TrimSpace(input.Email) == "" {
		return 0, session.TokenPair{}, auth.ErrInvalidCredentials
	}
	if strings.TrimSpace(input.Username) == "" {
		input.Username = strings.TrimSpace(input.Email)
	}
	enroll := auth.NewEnrollment(b.store.within, policy)
	var pair session.TokenPair
	id, err := enroll.CreateLocal(ctx, input, func(ctx context.Context, tx Store, a auth.NewAccount) (int64, error) {
		id, err := tx.insert(ctx, tx.db, NewAccount{NewAccount: a})
		if err != nil {
			return 0, err
		}
		if id <= 0 {
			return 0, auth.ErrInvalidAccountID
		}
		owner, err := owners.Lookup(ctx, tx.accounts(), id, true)
		if err != nil {
			return 0, err
		}
		ttl := b.policy.Login.SessionTTL
		if ttl <= 0 {
			ttl = 24 * time.Hour
		}
		if remember {
			ttl = b.policy.Login.RememberTTL
			if ttl <= 0 {
				ttl = 30 * 24 * time.Hour
			}
		}
		row, refresh, err := auth.NewLoginSession(id, ttl, 0, client)
		if err != nil {
			return 0, err
		}
		if err := tx.Sessions().InsertSession(ctx, row); err != nil {
			return 0, err
		}
		if err := tx.db.Query[account.User]().UpdateByID(ctx, id, map[string]any{
			"last_login_at": row.CreatedAt,
			"last_seen_at":  row.CreatedAt,
			"updated_at":    row.CreatedAt,
		}); err != nil {
			return 0, err
		}
		result := auth.LoginResult{
			AccountID: id,
			Username:  owner.Username,
			Refresh:   refresh,
			ExpiresAt: row.ExpiresAt,
		}
		pair, err = result.Sign(b.signer, b.policy.AccessTTL)
		return id, err
	})
	if err != nil {
		return 0, session.TokenPair{}, err
	}
	return id, pair, nil
}

// EnsureLocal creates a configured account once without replacing existing credentials.
// The caller decides whether bootstrapping is allowed in this environment.
func (s Store) EnsureLocal(ctx context.Context, policy auth.PasswordPolicy, input auth.LocalCredentials) (bool, error) {
	name := strings.ToLower(strings.TrimSpace(input.Username))
	if name == "" || input.Password == "" {
		return false, auth.ErrInvalidCredentials
	}
	if _, err := s.lookup(ctx, name, false); err == nil {
		return false, nil
	} else if !errors.Is(err, auth.ErrAccountNotFound) {
		return false, err
	}
	_, err := s.CreateLocal(ctx, policy, input)
	if err != nil {
		// Another process may have committed the same username while we prepared the account.
		if _, found := s.lookup(ctx, name, false); found == nil {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

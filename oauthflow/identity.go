package oauthflow

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/session"
)

// Identity maps the existing provider-subject linkage without persisting provider credentials.
// UserID is the Project's account ID; Provider and ProviderSubject form the immutable external key.
type Identity struct {
	ID                    int64
	UserID                int64
	Provider              string
	ProviderSubject       string
	ProviderEmail         string
	ProviderEmailVerified bool
	ProviderUsername      string
	ProviderDisplayName   string
	ProviderAvatarURL     string
	LastLoginAt           *time.Time
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

// Complete consumes state once, resolves the provider outside storage transactions, and commits all local changes together.
// Failure after the state claim requires a new authorization flow, including provider and infrastructure failures.
// Use CompleteBrowser to sign access before committing the login. Complete leaves issuance to the caller.
func (flows *Flow) Complete(ctx context.Context, provider oauth.Provider, input CompleteInput) (Result, error) {
	return flows.CompletePrepared(ctx, provider, input, nil)
}

// CompletePrepared signs or prepares a provisional local login before commit. It claims state independently so a failed local transaction cannot replay a provider callback.
func (flows *Flow) CompletePrepared(ctx context.Context, provider oauth.Provider, input CompleteInput, prepare func(Tx, auth.LoginResult) error) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if !provider.Enabled() {
		return Result{}, oauth.ErrDisabled
	}
	state, err := flows.claim(ctx, provider, input)
	if err != nil {
		return Result{}, err
	}
	identity, err := provider.ResolveIdentity(ctx, oauth.Callback{Code: strings.TrimSpace(input.Code), State: state.State, RedirectURI: state.CallbackURI, CodeVerifier: state.CodeVerifier, Nonce: state.Nonce})
	if err != nil {
		return Result{}, err
	}
	identity.Provider = strings.ToLower(strings.TrimSpace(identity.Provider))
	if identity.Provider == "" {
		identity.Provider = state.Provider
	}
	identity.Subject = strings.TrimSpace(identity.Subject)
	identity.Email = strings.ToLower(strings.TrimSpace(identity.Email))
	if identity.Provider != state.Provider || identity.Subject == "" {
		return Result{}, oauth.ErrInvalidIdentity
	}
	if identity.Email == "" {
		identity.EmailVerified = false
	}
	var result Result
	err = flows.store.WithinOAuth(ctx, func(tx Tx) error {
		if state.LinkUserID != nil {
			account, err := flows.lockPrincipal(ctx, tx, input.Principal)
			if err != nil {
				return err
			}
			if account.ID != *state.LinkUserID || input.Principal.SessionID != state.LinkSessionID {
				return ErrUnauthorized
			}
			linked, err := flows.linkIdentity(ctx, tx, account, identity)
			if err != nil {
				return err
			}
			result = Result{AccountID: account.ID, Identity: linked, RedirectTo: state.RedirectTo, Linked: true}
			return nil
		}
		var err error
		result, err = flows.resolveIdentity(ctx, tx, identity, input, true)
		result.RedirectTo = state.RedirectTo
		if err != nil || prepare == nil {
			return err
		}
		return prepare(tx, result.Login)
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

// resolveIdentity keeps eligibility, identity refresh, account admission and optional session creation in one transaction.
func (flows *Flow) resolveIdentity(ctx context.Context, tx Tx, identity oauth.Identity, input CompleteInput, issueSession bool) (Result, error) {
	row, err := readIdentity(tx, identity.Provider, identity.Subject, false)
	var account Account
	created := false
	now := time.Now().UTC()
	if err == nil {
		account, err = tx.Lock(ctx, row.UserID)
		if oauthMissing(err) {
			return Result{}, ErrUnauthorized
		}
		if err != nil {
			return Result{}, err
		}
		current, err := readIdentity(tx, identity.Provider, identity.Subject, true)
		if errors.Is(err, ErrIdentityNotFound) {
			return Result{}, ErrIdentityNotFound
		}
		if err != nil {
			return Result{}, err
		}
		if current.ID != row.ID || current.UserID != account.ID {
			return Result{}, ErrAlreadyLinked
		}
		row = current
	} else if errors.Is(err, ErrIdentityNotFound) {
		if identity.Email != "" {
			_, err := tx.ByEmail(ctx, identity.Email)
			if err == nil {
				return Result{}, ErrLinkRequired
			}
			if !oauthMissing(err) {
				return Result{}, err
			}
		}
		if !flows.options.AllowSignup {
			return Result{}, ErrSignupDisabled
		}
		account, err = tx.Create(ctx, identity, now)
		if err != nil {
			return Result{}, err
		}
		if account.ID <= 0 {
			return Result{}, auth.ErrInvalidAccountID
		}
		createdID := account.ID
		account, err = tx.Lock(ctx, createdID)
		if err != nil {
			return Result{}, err
		}
		if account.ID != createdID {
			return Result{}, auth.ErrInvalidAccountID
		}
		created = true
	} else {
		return Result{}, err
	}
	if !account.Active {
		return Result{}, ErrUnauthorized
	}
	if created {
		row = oauthIdentitySnapshot(account.ID, identity, now)
		if err := tx.InsertIdentity(&row); err != nil {
			return Result{}, err
		}
	} else if err := refreshOAuthIdentity(tx, &row, identity, now); err != nil {
		return Result{}, err
	}
	if identity.EmailVerified && identity.Email != "" && strings.EqualFold(identity.Email, account.Email) {
		if err := tx.VerifyEmail(ctx, account.ID, identity.Email, now); err != nil {
			return Result{}, err
		}
	}
	if !issueSession {
		return Result{AccountID: account.ID, Identity: row, Created: created}, nil
	}
	if err := tx.RecordLogin(ctx, account.ID, now); err != nil {
		return Result{}, err
	}
	createdSession, refresh, err := auth.NewLoginSession(account.ID, flows.options.SessionTTL, flows.options.SessionIdleTTL, session.Client{UserAgent: input.UserAgent, IPAddress: input.IPAddress})
	if err != nil {
		return Result{}, err
	}
	if err := tx.InsertSession(ctx, createdSession); err != nil {
		return Result{}, err
	}
	return Result{AccountID: account.ID, Identity: row, Created: created, Login: auth.LoginResult{AccountID: account.ID, Username: account.Username, Refresh: refresh, ExpiresAt: createdSession.ExpiresAt}}, nil
}

// linkIdentity never transfers an existing subject to another account or auto-links by email.
func (flows *Flow) linkIdentity(ctx context.Context, tx Tx, account Account, identity oauth.Identity) (Identity, error) {
	now := time.Now().UTC()
	row, err := readIdentity(tx, identity.Provider, identity.Subject, true)
	if err == nil {
		if row.UserID != account.ID {
			return Identity{}, ErrAlreadyLinked
		}
		if err := refreshOAuthIdentity(tx, &row, identity, now); err != nil {
			return Identity{}, err
		}
	} else if errors.Is(err, ErrIdentityNotFound) {
		row = oauthIdentitySnapshot(account.ID, identity, now)
		if err := tx.InsertIdentity(&row); err != nil {
			return Identity{}, err
		}
	} else {
		return Identity{}, err
	}
	if identity.EmailVerified && identity.Email != "" && strings.EqualFold(identity.Email, account.Email) {
		if err := tx.VerifyEmail(ctx, account.ID, identity.Email, now); err != nil {
			return Identity{}, err
		}
	}
	return row, nil
}

// Identities lists linkage metadata only after checking current account and session ownership.
func (flows *Flow) Identities(ctx context.Context, principal auth.Principal) ([]Identity, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var rows []Identity
	err := flows.store.WithinOAuth(ctx, func(tx Tx) error {
		if _, err := flows.lockPrincipal(ctx, tx, principal); err != nil {
			return err
		}
		var err error
		rows, err = tx.Identities(principal.AccountID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return rows, nil
}

// Unlink preserves at least one usable sign-in method while serializing with every account identity mutation.
func (flows *Flow) Unlink(ctx context.Context, principal auth.Principal, provider, subject string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return flows.store.WithinOAuth(ctx, func(tx Tx) error {
		account, err := flows.lockPrincipal(ctx, tx, principal)
		if err != nil {
			return err
		}
		return unlinkOAuthIdentity(tx, account, provider, subject)
	})
}

// unlinkOAuthIdentity requires the caller to hold the owning account write lock.
func unlinkOAuthIdentity(tx Tx, account Account, provider, subject string) error {
	row, err := readIdentity(tx, strings.ToLower(strings.TrimSpace(provider)), strings.TrimSpace(subject), true)
	if errors.Is(err, ErrIdentityNotFound) {
		return ErrIdentityNotFound
	}
	if err != nil {
		return err
	}
	if row.UserID != account.ID {
		return ErrUnauthorized
	}
	count, err := tx.IdentityCount(account.ID)
	if err != nil {
		return err
	}
	if count <= 1 && !account.HasLocalPassword {
		return ErrLastAuthMethod
	}
	return tx.DeleteIdentity(row.ID, account.ID)
}

// readIdentity prevents a database collation from merging distinct provider subjects.
func readIdentity(tx Tx, provider, subject string, lock bool) (Identity, error) {
	row, err := tx.Identity(provider, subject, lock)
	if err != nil {
		return Identity{}, err
	}
	if row.Provider != provider || row.ProviderSubject != subject {
		return Identity{}, ErrAlreadyLinked
	}
	return row, nil
}

// oauthIdentitySnapshot excludes access tokens, refresh credentials and raw provider profiles from storage.
func oauthIdentitySnapshot(accountID int64, identity oauth.Identity, now time.Time) Identity {
	return Identity{UserID: accountID, Provider: identity.Provider, ProviderSubject: identity.Subject, ProviderEmail: identity.Email, ProviderEmailVerified: identity.EmailVerified, ProviderUsername: strings.TrimSpace(identity.Username), ProviderDisplayName: strings.TrimSpace(identity.DisplayName), ProviderAvatarURL: strings.TrimSpace(identity.AvatarURL), LastLoginAt: &now, CreatedAt: now, UpdatedAt: now}
}

// refreshOAuthIdentity updates display facts without permitting ownership or external key changes.
func refreshOAuthIdentity(tx Tx, row *Identity, identity oauth.Identity, now time.Time) error {
	values := oauthIdentitySnapshot(row.UserID, identity, now)
	values.ID = row.ID
	values.CreatedAt = row.CreatedAt
	if err := tx.UpdateIdentity(values); err != nil {
		return err
	}
	*row = values
	return nil
}

// oauthMissing normalizes the missing-account conventions supported by stock and custom bindings.
func oauthMissing(err error) bool {
	return errors.Is(err, auth.ErrAccountNotFound)
}

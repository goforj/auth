package auth

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/goforj/auth/session"
)

// placeholder preserves bcrypt work for missing users without accepting a credential.
const placeholder = "$2a$10$7EqJtq98hPqEX7fNZaFWoOHi9r4XN0S7MsOoJ162i3A1Q9nX6F6e6"

// Service runs the login policy independently of the storage implementation.
type Service struct {
	store       LoginStore
	policy      LoginPolicy
	passwords   Passwords
	idleTimeout time.Duration
}

// New binds the login store with the existing credential and lifetime defaults.
func New(store LoginStore) *Service {
	return Service{store: store, passwords: Bcrypt{}}.WithPolicy(LoginPolicy{})
}

// WithPasswords returns a copy using the same codec for preparation and verification.
func (login Service) WithPasswords(passwords Passwords) *Service {
	login.passwords = passwords
	return &login
}

// PrepareLocal validates and hashes before the Project opens an enrollment transaction.
func (login *Service) PrepareLocal(policy PasswordPolicy, input LocalCredentials) (NewAccount, error) {
	return policy.prepare(input, login.passwords)
}

// WithPolicy returns a copy with nonpositive fields resolved to their defaults.
func (login Service) WithPolicy(policy LoginPolicy) *Service {
	if policy.LockoutAttempts <= 0 {
		policy.LockoutAttempts = 5
	}
	if policy.LockoutDuration <= 0 {
		policy.LockoutDuration = 15 * time.Minute
	}
	if policy.RateLimitAttempts <= 0 {
		policy.RateLimitAttempts = 10
	}
	if policy.RateLimitDuration <= 0 {
		policy.RateLimitDuration = 15 * time.Minute
	}
	if policy.SessionTTL <= 0 {
		policy.SessionTTL = 24 * time.Hour
	}
	if policy.RememberTTL <= 0 {
		policy.RememberTTL = 30 * 24 * time.Hour
	}

	login.policy = policy
	return &login
}

// Authenticate commits expected denials with their counters and withholds results on storage failure.
func (login *Service) Authenticate(ctx context.Context, input LoginInput) (LoginResult, error) {
	return login.AuthenticatePrepared(ctx, input, nil)
}

// AuthenticatePrepared runs prepare before commit. Keep all provisional results private until success.
func (login *Service) AuthenticatePrepared(ctx context.Context, input LoginInput, prepare func(LoginTx, LoginResult) error) (LoginResult, error) {
	if err := ctx.Err(); err != nil {
		return LoginResult{}, err
	}
	identifier := strings.ToLower(strings.TrimSpace(input.Login))
	ip := normalizeLoginIP(input.IPAddress)
	now := time.Now().UTC()
	if identifier != "" {
		until, err := login.store.BlockedUntil(ctx, identifier, ip)
		if err != nil {
			return LoginResult{}, err
		}
		if until.After(now) {
			return LoginResult{}, ErrRateLimited
		}
	}
	observed, err := login.store.ByLogin(ctx, identifier)
	missing := errors.Is(err, ErrAccountNotFound)
	if err != nil && !missing {
		return LoginResult{}, err
	}
	if !missing {
		if observed.LockedUntil != nil && observed.LockedUntil.After(now) {
			return LoginResult{}, ErrAccountLocked
		}
		if !observed.Active {
			return LoginResult{}, ErrInvalidCredentials
		}
	}
	hash := observed.PasswordHash
	if missing || hash == placeholder {
		hash = ""
	}
	matched, err := login.passwords.Verify(hash, input.Password)
	if err != nil {
		return LoginResult{}, err
	}
	passwordMatches := matched && !missing && hash != ""
	var result LoginResult
	var denial error
	err = login.store.WithinLogin(ctx, func(tx LoginTx) error {
		now := time.Now().UTC()
		var attempt Attempt
		var err error
		if identifier != "" {
			attempt, err = tx.LockAttempt(ctx, identifier, ip, now)
		}
		if err != nil {
			return err
		}
		if attempt.BlockedUntil != nil && attempt.BlockedUntil.After(now) {
			denial = ErrRateLimited
			return nil
		}
		current, err := tx.ByLogin(ctx, identifier)
		if err != nil && !errors.Is(err, ErrAccountNotFound) {
			return err
		}
		found := err == nil
		if found && current.LockedUntil != nil && current.LockedUntil.After(now) {
			denial = ErrAccountLocked
			return nil
		}
		if found && !current.Active {
			denial = ErrInvalidCredentials
			return nil
		}
		if !found || !passwordMatches || current.ID != observed.ID || current.PasswordHash != observed.PasswordHash {
			denial = ErrInvalidCredentials
			if identifier == "" {
				return nil
			}
			limited, err := login.recordAttempt(ctx, tx, attempt, now)
			if err != nil {
				return err
			}
			if found {
				locked, err := tx.RecordFailure(ctx, current.ID, login.policy, now)
				if err != nil {
					return err
				}
				if locked {
					denial = ErrAccountLocked
					return nil
				}
			}
			if limited {
				denial = ErrRateLimited
			}
			return nil
		}
		matched, err := tx.CompleteLogin(ctx, observed, now)
		if err != nil {
			return err
		}
		if !matched {
			denial = ErrInvalidCredentials
			return nil
		}
		ttl := login.policy.SessionTTL
		if input.Remember {
			ttl = login.policy.RememberTTL
		}
		if current.ID <= 0 {
			return errors.New("auth: account adapter returned a nonpositive ID")
		}
		row, refresh, err := NewLoginSession(current.ID, ttl, login.idleTimeout, session.Client{UserAgent: input.UserAgent, IPAddress: input.IPAddress})
		if err != nil {
			return err
		}
		if err := tx.InsertSession(ctx, row); err != nil {
			return err
		}
		if identifier != "" {
			if err := tx.ClearAttempt(ctx, identifier, ip); err != nil {
				return err
			}
		}
		result = LoginResult{AccountID: current.ID, Username: current.Username, Refresh: refresh, ExpiresAt: row.ExpiresAt}
		if prepare != nil {
			return prepare(tx, result)
		}
		return nil
	})
	if err != nil {
		return LoginResult{}, err
	}
	if denial != nil {
		return LoginResult{}, denial
	}
	return result, nil
}

// recordAttempt retains the legacy reset-on-expired-block rule rather than imposing a sliding window.
func (login *Service) recordAttempt(ctx context.Context, tx LoginTx, attempt Attempt, now time.Time) (bool, error) {
	if attempt.BlockedUntil != nil && !attempt.BlockedUntil.After(now) {
		attempt.FailedAttempts = 0
		attempt.BlockedUntil = nil
		attempt.FirstFailedAt = now
	}
	attempt.FailedAttempts++
	attempt.LastFailedAt = now
	if attempt.FailedAttempts >= login.policy.RateLimitAttempts {
		until := now.Add(login.policy.RateLimitDuration)
		attempt.BlockedUntil = &until
	}
	if err := tx.SaveAttempt(ctx, attempt); err != nil {
		return false, err
	}
	return attempt.BlockedUntil != nil && attempt.BlockedUntil.After(now), nil
}

// normalizeLoginIP retains the original host/port normalization for throttle keys and session metadata.
func normalizeLoginIP(value string) string {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil && host != "" {
		return strings.TrimSpace(host)
	}
	return value
}

// NewLoginSession prepares a digest-only row and a separate refresh secret for a verified account.
// Publish the secret only after the caller's transaction commits.
func NewLoginSession(accountID int64, ttl, idle time.Duration, client session.Client) (LoginSession, session.RefreshToken, error) {
	if accountID <= 0 || ttl <= 0 {
		return LoginSession{}, session.RefreshToken{}, session.ErrInvalidRefresh
	}
	idle = max(idle, 0)
	client.UserAgent = strings.TrimSpace(client.UserAgent)
	client.IPAddress = normalizeLoginIP(client.IPAddress)
	id, err := session.NewSessionID()
	if err != nil {
		return LoginSession{}, session.RefreshToken{}, err
	}
	refresh, err := session.NewRefreshToken(id)
	if err != nil {
		return LoginSession{}, session.RefreshToken{}, err
	}
	created := time.Now().UTC()
	absolute := created.Add(ttl)
	row := LoginSession{
		Principal: Principal{AccountID: accountID, SessionID: id},
		Digest:    refresh.Digest(), CreatedAt: created,
		AbsoluteExpiresAt: absolute, IdleTimeout: idle,
		ExpiresAt: sessionDeadline(created, absolute, idle),
		Client:    client,
	}
	return row, refresh, nil
}

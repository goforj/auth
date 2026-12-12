package authgorm

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
)

// ErrBrowserUnauthorized indicates that no presented credential establishes a currently eligible browser session.
var ErrBrowserUnauthorized = auth.ErrBrowserUnauthorized

// browserActivityInterval preserves bounded account and session activity writes for authenticated requests.
const browserActivityInterval = 5 * time.Minute

// AccessCredentials signs and verifies access credentials without owning App configuration or HTTP cookies.
// A configured *session.AccessTokens implements this interface directly.
type AccessCredentials interface {
	auth.AccessCredentials
}

// BrowserPolicy supplies the App's evaluated access, renewal, and idle durations.
// Nonpositive access and renewal durations use 15 minutes and 24 hours; nonpositive idle disables idle expiry.
type BrowserPolicy struct{ AccessTTL, SessionTTL, IdleTTL time.Duration }

// BrowserAccount couples authoritative eligibility with the Project's typed public profile.
type BrowserAccount[Profile any] struct {
	ID         int64
	Username   string
	Active     bool
	LastSeenAt *time.Time
	Profile    Profile
}

// BrowserAccounts provides authoritative eligibility and targeted activity without exposing account credentials.
// Profile must return the requested account ID, with current Active state from the same physical auth database.
type BrowserAccounts[Profile any] interface {
	Profile(context.Context, int64) (BrowserAccount[Profile], error)
	Touch(context.Context, int64, time.Time) error
}

// BrowserAuthentication owns protected authentication, strict refresh, activity, and browser sliding transitions.
// The App retains request parsing, profile presentation, metrics, signing-key lookup, and cookie policy.
type BrowserAuthentication[Profile any] struct {
	store    *gormsession.Store
	browser  *gormsession.BrowserStore
	accounts BrowserAccounts[Profile]
	tokens   AccessCredentials
	policy   BrowserPolicy
}

// BrowserResult returns a verified subject and only cookies that this operation is allowed to publish.
// Tokens is nil for unchanged valid access. A non-nil pair may still have an empty refresh value.
type BrowserResult[Profile any] struct {
	Principal auth.Principal
	Account   BrowserAccount[Profile]
	Session   gormsession.Record
	Tokens    *session.TokenPair
	// UsedRefresh identifies the attempted refresh path even on denial, for App instrumentation.
	UsedRefresh bool
}

// Context binds the verified result to the caller's context without introducing transport request objects.
func (result BrowserResult[Profile]) Context(ctx context.Context) context.Context {
	return auth.WithPrincipal(ctx, result.Principal)
}

// IssuedTokens returns the cookie changes committed for this request.
func (result BrowserResult[Profile]) IssuedTokens() *session.TokenPair {
	return result.Tokens
}

// PublicProfile returns the Project's public view for downstream request handlers.
func (result BrowserResult[Profile]) PublicProfile() Profile {
	return result.Account.Profile
}

// NewBrowserAuthentication binds the authoritative session connection, Project account view, and access signer.
// Projects must apply the optional browser-session migration before enabling protected recovery or refresh.
func NewBrowserAuthentication[Profile any](open func() (*gorm.DB, error), accounts BrowserAccounts[Profile], tokens AccessCredentials, policy BrowserPolicy) *BrowserAuthentication[Profile] {
	if policy.SessionTTL <= 0 {
		policy.SessionTTL = 24 * time.Hour
	}
	return &BrowserAuthentication[Profile]{store: gormsession.New(open, policy.IdleTTL), browser: gormsession.NewBrowser(open, policy.IdleTTL), accounts: accounts, tokens: tokens, policy: policy}
}

// Authenticate verifies access first and falls back only after an access-credential or session denial.
// A refresh for another session never rotates the subject established by valid access.
func (browser *BrowserAuthentication[Profile]) Authenticate(ctx context.Context, access, refresh string, client gormsession.Client) (BrowserResult[Profile], error) {
	if strings.TrimSpace(access) != "" {
		claims, err := browser.tokens.Verify(access)
		if err == nil {
			row, readErr := browser.store.Active(ctx, claims.SessionID)
			if readErr == nil && row.UserID == claims.AccountID {
				account, err := browser.account(ctx, row.UserID)
				if err != nil {
					return BrowserResult[Profile]{}, err
				}
				return browser.access(ctx, account, row, refresh, client)
			}
			if readErr != nil && !errors.Is(readErr, gormsession.ErrInactive) {
				return BrowserResult[Profile]{}, readErr
			}
		} else if !errors.Is(err, session.ErrInvalidAccess) {
			return BrowserResult[Profile]{}, err
		}
	}
	result, err := browser.refresh(ctx, refresh, client, false)
	result.UsedRefresh = true
	return result, err
}

// Refresh requires the current refresh credential and publishes a successor only for its strict CAS winner.
func (browser *BrowserAuthentication[Profile]) Refresh(ctx context.Context, refresh string, client gormsession.Client) (BrowserResult[Profile], error) {
	result, err := browser.refresh(ctx, refresh, client, true)
	result.UsedRefresh = true
	return result, err
}

// account denies missing, inactive, and incorrectly mapped accounts while preserving operational failures.
func (browser *BrowserAuthentication[Profile]) account(ctx context.Context, id int64) (BrowserAccount[Profile], error) {
	account, err := browser.accounts.Profile(ctx, id)
	if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, auth.ErrAccountNotFound) {
		return BrowserAccount[Profile]{}, ErrBrowserUnauthorized
	}
	if err != nil {
		return BrowserAccount[Profile]{}, err
	}
	if account.ID != id || !account.Active {
		return BrowserAccount[Profile]{}, ErrBrowserUnauthorized
	}
	return account, nil
}

// access keeps current access authoritative while guarding due activity and optional refresh lifetime maintenance.
func (browser *BrowserAuthentication[Profile]) access(ctx context.Context, account BrowserAccount[Profile], row gormsession.Record, encoded string, client gormsession.Client) (BrowserResult[Profile], error) {
	now := time.Now().UTC()
	interval := browserActivityInterval
	// Coalescing short idle windows can expire a browser whose requests are each less than one idle window apart.
	if browser.policy.IdleTTL > 0 && browser.policy.IdleTTL <= 2*browserActivityInterval {
		interval = 0
	}
	if activityDue(row.LastSeenAt, now, interval) {
		at, err := browser.store.Touch(ctx, account.ID, row.ID)
		if err != nil {
			return BrowserResult[Profile]{}, browserDenial(err)
		}
		row.LastSeenAt = &at
	}
	if activityDue(account.LastSeenAt, now, browserActivityInterval) {
		_ = browser.accounts.Touch(ctx, account.ID, now)
	}
	account.LastSeenAt = &now
	result := browser.result(account, row, false)
	refresh, err := session.ParseRefreshToken(encoded)
	if err != nil || refresh.SessionID() != row.ID {
		return result, nil
	}
	// Sign before CAS so a signing failure cannot consume the browser's proven refresh credential.
	tokens, err := browser.sign(account, row)
	if err != nil {
		return BrowserResult[Profile]{}, err
	}
	recovery, err := browser.browser.Recover(ctx, account.ID, refresh, browser.policy.SessionTTL, client, false)
	if errors.Is(err, gormsession.ErrInactive) {
		current, readErr := browser.store.Active(ctx, row.ID)
		if readErr != nil {
			return BrowserResult[Profile]{}, browserDenial(readErr)
		}
		if current.UserID != account.ID {
			return BrowserResult[Profile]{}, ErrBrowserUnauthorized
		}
		return result, nil
	}
	if err != nil {
		return BrowserResult[Profile]{}, err
	}
	result.Session = recovery.Record
	if recovery.Refresh.Encode() != "" {
		tokens.RefreshToken, tokens.RefreshExpiresAt = recovery.Refresh.Encode(), recovery.BrowserExpiresAt
		result.Tokens = &tokens
	}
	return result, nil
}

// refresh proves possession before any profile activity, completes required writes, then consumes only through CAS.
func (browser *BrowserAuthentication[Profile]) refresh(ctx context.Context, encoded string, client gormsession.Client, explicit bool) (BrowserResult[Profile], error) {
	refresh, err := session.ParseRefreshToken(encoded)
	if err != nil {
		return BrowserResult[Profile]{}, ErrBrowserUnauthorized
	}
	row, err := browser.browser.AuthenticateRefresh(ctx, refresh, client, !explicit)
	if err != nil {
		return BrowserResult[Profile]{}, browserDenial(err)
	}
	account, err := browser.account(ctx, row.UserID)
	if err != nil {
		return BrowserResult[Profile]{}, err
	}
	now := time.Now().UTC()
	if err := browser.accounts.Touch(ctx, account.ID, now); err != nil {
		return BrowserResult[Profile]{}, err
	}
	account.LastSeenAt = &now
	tokens, err := browser.sign(account, row)
	if err != nil {
		return BrowserResult[Profile]{}, err
	}
	result := browser.result(account, row, true)
	if explicit {
		next, expires, err := browser.browser.Rotate(ctx, refresh, browser.policy.SessionTTL, client)
		if err != nil {
			return BrowserResult[Profile]{}, browserDenial(err)
		}
		tokens.RefreshToken, tokens.RefreshExpiresAt = next.Encode(), expires
		result.Session.ExpiresAt = expires
	} else {
		recovery, err := browser.browser.Recover(ctx, account.ID, refresh, browser.policy.SessionTTL, client, true)
		if err != nil {
			return BrowserResult[Profile]{}, browserDenial(err)
		}
		result.Session = recovery.Record
		if recovery.Refresh.Encode() != "" {
			tokens.RefreshToken, tokens.RefreshExpiresAt = recovery.Refresh.Encode(), recovery.BrowserExpiresAt
		}
	}
	result.Tokens = &tokens
	return result, nil
}

// sign prepares access before a state transition and never returns the presented refresh value.
func (browser *BrowserAuthentication[Profile]) sign(account BrowserAccount[Profile], row gormsession.Record) (session.TokenPair, error) {
	return signAccess(browser.tokens, browser.policy.AccessTTL, account.ID, account.Username, row.ID, row.ExpiresAt)
}

// signAccess keeps initial and renewed access credentials on the same lifetime and claims policy.
func signAccess(signer AccessCredentials, ttl time.Duration, id int64, username, sessionID string, refreshExpiry time.Time) (session.TokenPair, error) {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	expires := time.Now().UTC().Add(ttl)
	access, err := signer.Sign(session.Access{AccountID: id, SessionID: sessionID, Username: username, ExpiresAt: expires})
	if err != nil {
		return session.TokenPair{}, err
	}
	return session.TokenPair{AccessToken: access, AccessExpiresAt: expires, RefreshExpiresAt: refreshExpiry}, nil
}

// result centralizes the account and session ownership of a successful browser operation.
func (browser *BrowserAuthentication[Profile]) result(account BrowserAccount[Profile], row gormsession.Record, recovered bool) BrowserResult[Profile] {
	return BrowserResult[Profile]{Principal: auth.Principal{AccountID: account.ID, SessionID: row.ID}, Account: account, Session: row, UsedRefresh: recovered}
}

// activityDue bounds activity writes while still treating legacy NULL activity as due.
func activityDue(previous *time.Time, now time.Time, interval time.Duration) bool {
	return previous == nil || now.Sub(*previous) >= interval
}

// browserDenial separates expected credential/session rejection from database or configuration failures.
func browserDenial(err error) error {
	if errors.Is(err, gormsession.ErrInactive) || errors.Is(err, session.ErrInvalidAccess) {
		return ErrBrowserUnauthorized
	}
	return err
}

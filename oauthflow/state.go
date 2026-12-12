package oauthflow

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/oauth"
)

// ErrState indicates a missing, expired, consumed or incorrectly bound provider callback.
var ErrState = errors.New("invalid oauth state")

// ErrUnauthorized indicates that current account and session ownership could not be established.
var ErrUnauthorized = errors.New("unauthorized oauth account")

// ErrLinkRequired indicates an email collision that requires an authenticated explicit link.
var ErrLinkRequired = errors.New("identity link required")

// ErrAlreadyLinked indicates that a provider subject belongs to another account.
var ErrAlreadyLinked = errors.New("identity already linked")

// ErrIdentityNotFound indicates an identity that is not linked to the authenticated account.
var ErrIdentityNotFound = errors.New("identity not found")

// ErrLastAuthMethod prevents removal of the account's last usable sign-in method.
var ErrLastAuthMethod = errors.New("last auth method")

// ErrSignupDisabled indicates that new provider accounts are not admitted by this App.
var ErrSignupDisabled = errors.New("oauth signup disabled")

// Options contains trusted App scope, account admission and session lifetime policy.
// AppID must be a stable unique identifier for this App.
// CallbackURI must return the configured callback for the provider, never a browser return URL.
// AllowSignup controls new account creation only; existing provider identities can still sign in.
type Options struct {
	AppID          string
	CallbackURI    func(provider string) string
	AllowSignup    bool
	StateTTL       time.Duration
	SessionTTL     time.Duration
	SessionIdleTTL time.Duration
}

// Flow owns persistent provider state, explicit identity linking and atomic provider sign-in.
// It never runs migrations or makes provider calls while holding a database transaction.
type Flow struct {
	store   Store
	options Options
}

// New binds account operations and trusted App callback configuration without opening storage.
func New(store Store, options Options) (*Flow, error) {
	options.AppID = strings.TrimSpace(options.AppID)
	if options.AppID == "" || options.CallbackURI == nil {
		return nil, oauth.ErrInvalidConfig
	}
	if options.StateTTL <= 0 {
		options.StateTTL = 10 * time.Minute
	}
	if options.SessionTTL <= 0 {
		options.SessionTTL = 24 * time.Hour
	}
	return &Flow{store: store, options: options}, nil
}

// StartInput selects the local post-callback destination and optional authenticated link owner.
// A link must retain the same verified account and session on completion.
type StartInput struct {
	RedirectTo string
	Link       *auth.Principal
}

// Start contains one authorization URL and its independently generated browser binding.
// Store BrowserBinding in a Secure, HttpOnly, callback-compatible cookie scoped to this flow.
// Do not place it in the provider URL. Use a separate cookie per state for concurrent flows.
type Start struct {
	AuthorizationURL string
	State            string
	BrowserBinding   string `json:"-"`
	ExpiresAt        time.Time
}

// CompleteInput carries callback data plus the browser's private binding and verified link principal.
// Client metadata is used only for the newly created local session, never to prove state ownership.
type CompleteInput struct {
	State          string
	Code           string `json:"-"`
	BrowserBinding string `json:"-"`
	Principal      auth.Principal
	UserAgent      string
	IPAddress      string
}

// Result returns only committed account linkage and session state.
// Linked completions preserve the existing session and return no new Login refresh credential.
type Result struct {
	AccountID  int64
	Identity   Identity
	Login      auth.LoginResult
	RedirectTo string
	Linked     bool
	Created    bool
}

// StateRecord preserves existing state columns while binding callbacks to browser, App and link session.
type StateRecord struct {
	ID                 int64
	Provider           string
	State              string
	CodeVerifier       string
	Nonce              string
	LinkUserID         *int64
	LinkSessionID      string
	BrowserBindingHash string
	AppID              string
	CallbackURI        string
	RedirectTo         string
	ExpiresAt          time.Time
	UsedAt             *time.Time
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

// Begin persists cryptographic callback bindings after verifying the optional link owner's current session.
func (flows *Flow) Begin(ctx context.Context, provider oauth.Provider, input StartInput) (Start, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Start{}, err
	}
	if !provider.Enabled() {
		return Start{}, oauth.ErrDisabled
	}
	name := strings.ToLower(strings.TrimSpace(provider.Name()))
	callbackURI := flows.options.CallbackURI(name)
	if name == "" || strings.TrimSpace(callbackURI) == "" {
		return Start{}, oauth.ErrInvalidConfig
	}
	state, err := oauthRandom(32)
	if err != nil {
		return Start{}, err
	}
	verifier, err := oauthRandom(48)
	if err != nil {
		return Start{}, err
	}
	nonce, err := oauthRandom(24)
	if err != nil {
		return Start{}, err
	}
	browser, err := oauthRandom(32)
	if err != nil {
		return Start{}, err
	}
	now := time.Now().UTC()
	row := StateRecord{Provider: name, State: state, CodeVerifier: verifier, Nonce: nonce, BrowserBindingHash: oauthBrowserBinding(provider, browser), AppID: flows.options.AppID, CallbackURI: callbackURI, RedirectTo: safeOAuthRedirect(input.RedirectTo), ExpiresAt: now.Add(flows.options.StateTTL), CreatedAt: now, UpdatedAt: now}
	authorizationURL, err := provider.AuthCodeURL(&oauth.State{State: state, CodeVerifier: verifier, Nonce: nonce}, callbackURI)
	if err != nil {
		return Start{}, err
	}
	err = flows.store.WithinOAuth(ctx, func(tx Tx) error {
		if input.Link != nil {
			if _, err := flows.lockPrincipal(ctx, tx, *input.Link); err != nil {
				return err
			}
			id := input.Link.AccountID
			row.LinkUserID = &id
			row.LinkSessionID = input.Link.SessionID
		}
		return tx.InsertState(row)
	})
	if err != nil {
		return Start{}, err
	}
	return Start{AuthorizationURL: authorizationURL, State: state, BrowserBinding: browser, ExpiresAt: row.ExpiresAt}, nil
}

// claim consumes a callback before contacting its provider so competing callbacks cannot exchange twice.
// A provider or subsequent persistence failure requires a fresh flow; state is never reopened.
func (flows *Flow) claim(ctx context.Context, provider oauth.Provider, input CompleteInput) (StateRecord, error) {
	name := strings.ToLower(strings.TrimSpace(provider.Name()))
	callbackURI := flows.options.CallbackURI(name)
	var row StateRecord
	err := flows.store.WithinOAuth(ctx, func(tx Tx) error {
		if strings.TrimSpace(input.State) == "" || strings.TrimSpace(input.Code) == "" || len(input.BrowserBinding) < 32 || callbackURI == "" {
			return ErrState
		}
		var err error
		claim := Claim{Provider: name, State: input.State, BrowserBindingHash: oauthBrowserBinding(provider, input.BrowserBinding), AppID: flows.options.AppID, CallbackURI: callbackURI, Principal: input.Principal}
		row, err = tx.ClaimState(claim, time.Now().UTC())
		if err != nil {
			return err
		}
		// Exact comparisons also protect stores with case-insensitive string columns.
		if !claim.matches(row) {
			return ErrState
		}
		return nil
	})
	return row, err
}

// matches verifies the returned scope before any code is sent to the provider.
func (c Claim) matches(s StateRecord) bool {
	if s.Provider != c.Provider || s.State != c.State || s.BrowserBindingHash != c.BrowserBindingHash || s.AppID != c.AppID || s.CallbackURI != c.CallbackURI || s.CodeVerifier == "" || s.Nonce == "" {
		return false
	}
	if s.LinkUserID == nil {
		return s.LinkSessionID == ""
	}
	return *s.LinkUserID > 0 && *s.LinkUserID == c.Principal.AccountID && s.LinkSessionID != "" && s.LinkSessionID == c.Principal.SessionID
}

// lockPrincipal serializes account mutations before verifying the original owned active session.
func (flows *Flow) lockPrincipal(ctx context.Context, tx Tx, principal auth.Principal) (Account, error) {
	if principal.AccountID <= 0 || principal.SessionID == "" {
		return Account{}, ErrUnauthorized
	}
	account, err := tx.Lock(ctx, principal.AccountID)
	if errors.Is(err, auth.ErrAccountNotFound) {
		return Account{}, ErrUnauthorized
	}
	if err != nil {
		return Account{}, err
	}
	if !account.Active || account.ID != principal.AccountID {
		return Account{}, ErrUnauthorized
	}
	owned, err := tx.OwnsSession(principal)
	if err != nil {
		return Account{}, err
	}
	if !owned {
		return Account{}, ErrUnauthorized
	}
	return account, nil
}

// oauthRandom creates independent URL-safe state, verifier, nonce and browser secrets.
func oauthRandom(size int) (string, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

// oauthBrowserBinding rejects a changed issuer before the authorization code can leave the App.
func oauthBrowserBinding(provider oauth.Provider, browser string) string {
	if binding := oauth.StateBinding(provider); binding != "" {
		mac := hmac.New(sha256.New, []byte(browser))
		mac.Write([]byte(binding))
		return hex.EncodeToString(mac.Sum(nil))
	}
	return oauthBindingDigest(browser)
}

// oauthBindingDigest avoids storing the browser's bearer secret in persistent state.
func oauthBindingDigest(binding string) string {
	digest := sha256.Sum256([]byte(binding))
	return hex.EncodeToString(digest[:])
}

// safeOAuthRedirect keeps the local navigation destination separate from trusted callback scope.
func safeOAuthRedirect(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "\\\r\n") {
		return "/api/v1/auth/me"
	}
	return value
}

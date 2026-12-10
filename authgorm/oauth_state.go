package authgorm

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
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/gorm"
)

// ErrOAuthState indicates a missing, expired, consumed or incorrectly bound provider callback.
var ErrOAuthState = errors.New("invalid oauth state")

// ErrOAuthUnauthorized indicates that current account and session ownership could not be established.
var ErrOAuthUnauthorized = errors.New("unauthorized oauth account")

// ErrOAuthLinkRequired indicates an email collision that requires an authenticated explicit link.
var ErrOAuthLinkRequired = errors.New("identity link required")

// ErrOAuthAlreadyLinked indicates that a provider subject belongs to another account.
var ErrOAuthAlreadyLinked = errors.New("identity already linked")

// ErrOAuthIdentityNotFound indicates an identity that is not linked to the authenticated account.
var ErrOAuthIdentityNotFound = errors.New("identity not found")

// ErrOAuthLastAuthMethod prevents removal of the account's last usable sign-in method.
var ErrOAuthLastAuthMethod = errors.New("last auth method")

// ErrOAuthSignupDisabled indicates that new provider accounts are not admitted by this App.
var ErrOAuthSignupDisabled = errors.New("oauth signup disabled")

// OAuthOptions contains trusted App scope, account admission and session lifetime policy.
// AppID must be a stable unique identifier for this App.
// CallbackURI must return the configured callback for the provider, never a browser return URL.
// AllowSignup controls new account creation only; existing provider identities can still sign in.
type OAuthOptions struct {
	AppID          string
	CallbackURI    func(provider string) string
	AllowSignup    bool
	StateTTL       time.Duration
	SessionTTL     time.Duration
	SessionIdleTTL time.Duration
}

// OAuth owns persistent provider state, explicit identity linking and atomic provider sign-in.
// It never runs migrations or makes provider calls while holding a database transaction.
type OAuth struct {
	browserSessions bool
	open            func() (*gorm.DB, error)
	bind            func(*gorm.DB) OAuthAccounts
	options         OAuthOptions
}

// NewOAuth binds account operations and trusted App callback configuration without opening storage.
func NewOAuth(open func() (*gorm.DB, error), bind func(*gorm.DB) OAuthAccounts, options OAuthOptions) (*OAuth, error) {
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
	return &OAuth{open: open, bind: bind, options: options}, nil
}

// OAuthStartInput selects the local post-callback destination and optional authenticated link owner.
// A link must retain the same verified account and session on completion.
type OAuthStartInput struct {
	RedirectTo string
	Link       *auth.Principal
}

// OAuthStart contains one authorization URL and its independently generated browser binding.
// Store BrowserBinding in a Secure, HttpOnly, callback-compatible cookie scoped to this flow.
// Do not place it in the provider URL. Use a separate cookie per state for concurrent flows.
type OAuthStart struct {
	AuthorizationURL string
	State            string
	BrowserBinding   string `json:"-"`
	ExpiresAt        time.Time
}

// OAuthCompleteInput carries callback data plus the browser's private binding and verified link principal.
// Client metadata is used only for the newly created local session, never to prove state ownership.
type OAuthCompleteInput struct {
	State          string
	Code           string `json:"-"`
	BrowserBinding string `json:"-"`
	Principal      auth.Principal
	UserAgent      string
	IPAddress      string
}

// OAuthResult returns only committed account linkage and session state.
// Linked completions preserve the existing session and return no new Login refresh credential.
type OAuthResult struct {
	AccountID  int64
	Identity   OAuthIdentity
	Login      auth.LoginResult
	RedirectTo string
	Linked     bool
	Created    bool
}

// oauthState preserves existing state columns while binding callbacks to browser, App and link session.
type oauthState struct {
	ID                 int64 `gorm:"primaryKey"`
	Provider           string
	State              string `gorm:"uniqueIndex"`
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

// TableName retains the Project-owned provider-state table.
func (oauthState) TableName() string { return "auth_oauth_states" }

// Begin persists cryptographic callback bindings after verifying the optional link owner's current session.
func (flows *OAuth) Begin(ctx context.Context, provider oauth.Provider, input OAuthStartInput) (OAuthStart, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return OAuthStart{}, err
	}
	if !provider.Enabled() {
		return OAuthStart{}, oauth.ErrDisabled
	}
	name := strings.ToLower(strings.TrimSpace(provider.Name()))
	callbackURI := flows.options.CallbackURI(name)
	if name == "" || strings.TrimSpace(callbackURI) == "" {
		return OAuthStart{}, oauth.ErrInvalidConfig
	}
	state, err := oauthRandom(32)
	if err != nil {
		return OAuthStart{}, err
	}
	verifier, err := oauthRandom(48)
	if err != nil {
		return OAuthStart{}, err
	}
	nonce, err := oauthRandom(24)
	if err != nil {
		return OAuthStart{}, err
	}
	browser, err := oauthRandom(32)
	if err != nil {
		return OAuthStart{}, err
	}
	now := time.Now().UTC()
	row := oauthState{Provider: name, State: state, CodeVerifier: verifier, Nonce: nonce, BrowserBindingHash: oauthBrowserBinding(provider, browser), AppID: flows.options.AppID, CallbackURI: callbackURI, RedirectTo: safeOAuthRedirect(input.RedirectTo), ExpiresAt: now.Add(flows.options.StateTTL), CreatedAt: now, UpdatedAt: now}
	authorizationURL, err := provider.AuthCodeURL(&oauth.State{State: state, CodeVerifier: verifier, Nonce: nonce}, callbackURI)
	if err != nil {
		return OAuthStart{}, err
	}
	db, err := flows.open()
	if err != nil {
		return OAuthStart{}, err
	}
	err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if input.Link != nil {
			if _, err := flows.lockPrincipal(ctx, tx, *input.Link); err != nil {
				return err
			}
			id := input.Link.AccountID
			row.LinkUserID = &id
			row.LinkSessionID = input.Link.SessionID
		}
		return tx.Create(&row).Error
	})
	if err != nil {
		return OAuthStart{}, err
	}
	return OAuthStart{AuthorizationURL: authorizationURL, State: state, BrowserBinding: browser, ExpiresAt: row.ExpiresAt}, nil
}

// claim consumes a callback before contacting its provider so competing callbacks cannot exchange twice.
// A provider or subsequent persistence failure requires a fresh flow; state is never reopened.
func (flows *OAuth) claim(ctx context.Context, db *gorm.DB, provider oauth.Provider, input OAuthCompleteInput) (oauthState, error) {
	name := strings.ToLower(strings.TrimSpace(provider.Name()))
	callbackURI := flows.options.CallbackURI(name)
	if strings.TrimSpace(input.State) == "" || strings.TrimSpace(input.Code) == "" || len(input.BrowserBinding) < 32 || callbackURI == "" {
		return oauthState{}, ErrOAuthState
	}
	now := time.Now().UTC()
	var row oauthState
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		query := tx.Model(&oauthState{}).Where("provider = ? AND state = ? AND browser_binding_hash = ? AND app_id = ? AND callback_uri = ? AND used_at IS NULL AND expires_at > ?", name, input.State, oauthBrowserBinding(provider, input.BrowserBinding), flows.options.AppID, callbackURI, now)
		// Binding the original principal in the claim also leaves an invalid browser/account attempt unconsumed.
		if input.Principal.AccountID > 0 && input.Principal.SessionID != "" {
			query = query.Where("link_user_id IS NULL OR (link_user_id = ? AND link_session_id = ?)", input.Principal.AccountID, input.Principal.SessionID)
		} else {
			query = query.Where("link_user_id IS NULL")
		}
		result := query.Updates(map[string]any{"used_at": now, "updated_at": now})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrOAuthState
		}
		if err := tx.Where("provider = ? AND state = ?", name, input.State).Take(&row).Error; err != nil {
			return err
		}
		// Legacy pending states have no proven browser, callback or original session binding.
		if row.CodeVerifier == "" || row.Nonce == "" || (row.LinkUserID != nil && row.LinkSessionID == "") {
			return ErrOAuthState
		}
		return nil
	})
	return row, err
}

// lockPrincipal serializes account mutations before verifying the original owned active session.
func (flows *OAuth) lockPrincipal(ctx context.Context, tx *gorm.DB, principal auth.Principal) (OAuthAccount, error) {
	if principal.AccountID <= 0 || principal.SessionID == "" {
		return OAuthAccount{}, ErrOAuthUnauthorized
	}
	account, err := flows.bind(tx).Lock(ctx, principal.AccountID)
	if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, auth.ErrAccountNotFound) {
		return OAuthAccount{}, ErrOAuthUnauthorized
	}
	if err != nil {
		return OAuthAccount{}, err
	}
	if !account.Active || account.ID != principal.AccountID {
		return OAuthAccount{}, ErrOAuthUnauthorized
	}
	store := gormsession.New(func() (*gorm.DB, error) { return tx, nil }, flows.options.SessionIdleTTL)
	session, err := store.Active(ctx, principal.SessionID)
	if errors.Is(err, gormsession.ErrInactive) {
		return OAuthAccount{}, ErrOAuthUnauthorized
	}
	if err != nil {
		return OAuthAccount{}, err
	}
	if session.UserID != account.ID {
		return OAuthAccount{}, ErrOAuthUnauthorized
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

package authgorm

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/oauthflow"
	"gorm.io/gorm"
)

// ErrOAuthState indicates a missing, expired, consumed or incorrectly bound provider callback.
var ErrOAuthState = oauthflow.ErrState

// ErrOAuthUnauthorized indicates that current account and session ownership could not be established.
var ErrOAuthUnauthorized = oauthflow.ErrUnauthorized

// ErrOAuthLinkRequired indicates an email collision that requires an authenticated explicit link.
var ErrOAuthLinkRequired = oauthflow.ErrLinkRequired

// ErrOAuthAlreadyLinked indicates that a provider subject belongs to another account.
var ErrOAuthAlreadyLinked = oauthflow.ErrAlreadyLinked

// ErrOAuthIdentityNotFound indicates an identity that is not linked to the authenticated account.
var ErrOAuthIdentityNotFound = oauthflow.ErrIdentityNotFound

// ErrOAuthLastAuthMethod prevents removal of the account's last usable sign-in method.
var ErrOAuthLastAuthMethod = oauthflow.ErrLastAuthMethod

// ErrOAuthSignupDisabled indicates that new provider accounts are not admitted by this App.
var ErrOAuthSignupDisabled = oauthflow.ErrSignupDisabled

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

// flow resolves one Project connection per operation, including both callback transactions.
func (f *OAuth) flow() *oauthflow.Flow {
	options := oauthflow.Options(f.options)
	options.SessionIdleTTL = 0
	store := OAuthStore{open: sync.OnceValues(f.open), bind: f.bind, browser: f.browserSessions, idle: f.options.SessionIdleTTL}
	flow, err := oauthflow.New(store, options)
	if err != nil {
		panic(err)
	}
	return flow
}

// Begin binds the callback to the originating browser and optional link principal.
func (f *OAuth) Begin(ctx context.Context, p oauth.Provider, in OAuthStartInput) (OAuthStart, error) {
	r, err := f.flow().Begin(ctx, p, oauthflow.StartInput(in))
	return OAuthStart(r), err
}

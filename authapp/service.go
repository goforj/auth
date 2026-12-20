package authapp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/ormauth"
	"github.com/goforj/auth/session"
	"goforj.dev/cache"
	"goforj.dev/env/v3"
	"goforj.dev/orm"
	"goforj.dev/str/v3"
	"goforj.dev/web"
)

const (
	// AccessCookieName is the cookie that stores the short-lived access token.
	AccessCookieName = "auth_access"
	// RefreshCookieName is the cookie that stores the refresh-backed session token.
	RefreshCookieName = "auth_refresh"
	// lastSeenWriteInterval bounds how often request auth persists last_seen_at updates.
	lastSeenWriteInterval = 5 * time.Minute
	// refreshReplayGraceWindow tolerates short same-session refresh replay bursts
	// from concurrent browser requests right after access-cookie expiry.
	refreshReplayGraceWindow = 2 * time.Second
)

var (
	// ErrInvalidCredentials collapses missing-user, inactive-user, and bad-password failures.
	ErrInvalidCredentials = auth.ErrInvalidCredentials
	// ErrUnauthorized indicates that the current request does not have a valid auth session.
	ErrUnauthorized = errors.New("unauthorized")
	// ErrInvalidConfig indicates that required auth configuration is missing or invalid.
	ErrInvalidConfig = errors.New("invalid auth configuration")
	// ErrRateLimited indicates that auth requests must back off temporarily.
	ErrRateLimited = auth.ErrRateLimited
	// ErrAccountLocked indicates that the account is temporarily locked after repeated failures.
	ErrAccountLocked = auth.ErrAccountLocked
	// ErrInvalidPasswordResetToken indicates that the reset grant is missing, expired, or already used.
	ErrInvalidPasswordResetToken = errors.New("invalid password reset token")
	// ErrInvalidEmailVerificationToken indicates that the verification grant is missing, expired, or already used.
	ErrInvalidEmailVerificationToken = errors.New("invalid email verification token")
	// ErrEmailTaken indicates that the requested email address is already claimed by another user.
	ErrEmailTaken = auth.ErrEmailTaken
	// ErrUsernameTaken indicates that the requested username is already claimed by another user.
	ErrUsernameTaken = errors.New("username already in use")
	// ErrWeakPassword indicates that the supplied password does not satisfy current policy.
	ErrWeakPassword = auth.ErrWeakPassword
	// ErrIdentityLinkRequired indicates that a provider identity matches an existing account but is not linked yet.
	ErrIdentityLinkRequired = errors.New("identity link required")
	// ErrIdentityAlreadyLinked indicates that a provider identity is already linked to a different user.
	ErrIdentityAlreadyLinked = errors.New("identity already linked")
	// ErrIdentityNotFound indicates that the requested provider identity does not exist.
	ErrIdentityNotFound = errors.New("identity not found")
	// ErrLastAuthMethod indicates that removing the current auth method would strand the account.
	ErrLastAuthMethod = errors.New("last auth method")
	// ErrInvalidOAuthState indicates that the OAuth callback state is missing, expired, or already used.
	ErrInvalidOAuthState = errors.New("invalid oauth state")
)

type currentUserContextKey string

const currentUserKey currentUserContextKey = "auth.current_user"

// Service owns authentication, session issuance, and session lifecycle policy.
type Service struct {
	isolatedSigningKey string
	db                 orm.DB
	cache              *cache.Cache
	providers          *OAuthProviders
	delivery           Delivery
	logger             Logger
	options            Options
}

// SessionTokens contains the generated access and refresh token pair for a session.
type SessionTokens struct {
	AccessToken      string
	RefreshToken     string
	AccessExpiresAt  time.Time
	RefreshExpiresAt time.Time
	SessionID        string
}

// AuthenticateInput is the transport-neutral input required to start a local auth session.
type AuthenticateInput struct {
	Login     string
	Password  string
	Remember  bool
	UserAgent string
	IPAddress string
}

// RegisterInput is the transport-neutral input required to create a local user and start a session.
type RegisterInput struct {
	Username    string
	DisplayName string
	Email       string
	Password    string
	Remember    bool
	UserAgent   string
	IPAddress   string
}

// RegisterResult describes immediate sign-in or pending email verification.
type RegisterResult struct {
	User                      *User
	Tokens                    *SessionTokens
	RequiresEmailVerification bool
	VerificationToken         string
}

// TokenUser is the sanitized auth user payload returned to clients.
type TokenUser struct {
	ID              int64      `json:"id"`
	Username        string     `json:"username"`
	Email           string     `json:"email"`
	DisplayName     string     `json:"display_name"`
	AvatarURL       string     `json:"avatar_url"`
	Active          bool       `json:"active"`
	EmailVerifiedAt *time.Time `json:"email_verified_at"`
	LastLoginAt     *time.Time `json:"last_login_at"`
	LastSeenAt      *time.Time `json:"last_seen_at"`
	Timezone        string     `json:"timezone"`
	Locale          string     `json:"locale"`
}

// TokenSession is the sanitized auth session payload returned to clients.
type TokenSession struct {
	ID          string     `json:"id"`
	Current     bool       `json:"current"`
	DeviceLabel string     `json:"device_label"`
	ExpiresAt   time.Time  `json:"expires_at"`
	LastSeenAt  *time.Time `json:"last_seen_at"`
	UserAgent   string     `json:"user_agent"`
	IPAddress   string     `json:"ip_address"`
	CreatedAt   time.Time  `json:"created_at"`
}

// NewIsolatedService gives each in-process test App a separate signing key.
func NewIsolatedService(
	db orm.DB,
	cacheStore *cache.Cache,
	providers *OAuthProviders,
	delivery Delivery,
	logger Logger,
	options Options,
) *Service {
	service := NewService(
		db, cacheStore,
		providers,
		delivery, logger, options,
	)
	service.isolatedSigningKey = rand.Text() + rand.Text()
	return service
}

// NewService creates the generated auth service.
func NewService(
	db orm.DB,
	cacheStore *cache.Cache,
	providers *OAuthProviders,
	delivery Delivery,
	logger Logger,
	options Options,
) *Service {

	return &Service{
		db:        db,
		cache:     cacheStore,
		providers: providers,
		delivery:  delivery,
		logger:    logger,
		options:   options,
	}
}

// CurrentUser returns the authenticated user attached by auth middleware.
func CurrentUser(r web.Context) *User {
	user, _ := r.Get(string(currentUserKey)).(*User)
	return user
}

// RequireAuth ensures the request is authenticated before running the next handler.
func (s *Service) RequireAuth(next web.Handler) web.Handler {
	return func(r web.Context) error {
		_, err := s.AuthenticateRequest(r)
		if err != nil {
			// Do not clear cookies here. Protected requests can race with a
			// concurrent refresh flow, especially when a tab resumes and many
			// requests fan out together. Let the dedicated refresh/logout paths
			// own cookie invalidation instead of having arbitrary 401 responses
			// wipe browser auth state.
			return r.JSON(http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
		}
		return next(r)
	}
}

// AuthenticateRequest validates the current request cookies and attaches the current user to the web context.
func (s *Service) AuthenticateRequest(r web.Context) (_ *User, outErr error) {
	defer s.observe("request_auth", "na", &outErr)()
	user, err := s.authenticateRequest(r)
	if err != nil {
		return nil, err
	}
	r.Set(string(currentUserKey), user)
	return user, nil
}

// loginAccounts tracks which full user snapshot needs invalidation after a failed login.
type loginAccounts struct {
	auth.Accounts
	changed *int64
	tx      orm.DB
	user    *User
}

// RecordFailure defers cache invalidation until the transaction finishes.
func (a loginAccounts) RecordFailure(ctx context.Context, id int64, policy auth.LoginPolicy, now time.Time) (bool, error) {
	*a.changed = id
	return a.Accounts.RecordFailure(ctx, id, policy, now)
}

// CompleteLogin loads application fields before the session transaction commits.
func (a loginAccounts) CompleteLogin(ctx context.Context, c auth.Credential, now time.Time) (bool, error) {
	ok, err := a.Accounts.CompleteLogin(ctx, c, now)
	if err != nil || !ok {
		return ok, err
	}
	*a.user, err = a.tx.Query[User]().ByID(ctx, c.ID)
	return err == nil, err
}

// store shares the dialect used to open the injected database.
func (s *Service) store() *ormauth.Store {
	store := ormauth.New(s.db, s.options.Dialect)
	if s.options.CreateAccount != nil {
		return store.WithCreateAccount(s.options.CreateAccount)
	}
	return store
}

// browser shares the same activity and cache policy across login and protected requests.
func (s *Service) browser(store *ormauth.Store) (*ormauth.Browser, error) {
	signer, err := s.signer()
	if err != nil {
		return nil, err
	}
	policy := auth.LoginPolicy{
		LockoutAttempts:   s.loginLockoutAttempts(),
		LockoutDuration:   s.loginLockoutDuration(),
		RateLimitAttempts: s.loginRateLimitAttempts(),
		RateLimitDuration: s.loginRateLimitDuration(),
		SessionTTL:        s.refreshTTL(),
		RememberTTL:       s.rememberSessionTTL(),
	}
	return store.Browser(signer, ormauth.BrowserPolicy{
		Login:         policy,
		AccessTTL:     s.accessTTL(),
		IdleTimeout:   s.sessionIdleTTL(),
		WriteInterval: lastSeenWriteInterval,
		RotationGrace: refreshReplayGraceWindow,
		OnChange: func(ctx context.Context, p auth.Principal) {
			s.sessionsInvalidateSession(ctx, p.SessionID)
		},
	}), nil
}

// appTokens preserves the controller response shape.
func appTokens(pair session.TokenPair) (SessionTokens, error) {
	refresh, err := session.ParseRefreshToken(pair.RefreshToken)
	if err != nil {
		return SessionTokens{}, err
	}
	return SessionTokens{
		AccessToken:      pair.AccessToken,
		RefreshToken:     pair.RefreshToken,
		AccessExpiresAt:  pair.AccessExpiresAt,
		RefreshExpiresAt: pair.RefreshExpiresAt,
		SessionID:        refresh.SessionID(),
	}, nil
}

// Authenticate keeps application cache updates outside the login transaction.
func (s *Service) Authenticate(ctx context.Context, input AuthenticateInput) (_ *User, _ SessionTokens, outErr error) {
	defer s.observe("login", "na", &outErr)()
	var user User
	var changed int64
	store := s.store().WithAccounts(func(tx orm.DB, accounts auth.Accounts) auth.Accounts {
		return loginAccounts{Accounts: accounts, changed: &changed, tx: tx, user: &user}
	})
	browser, err := s.browser(store)
	if err != nil {
		return nil, SessionTokens{}, err
	}
	_, pair, err := browser.Login(ctx, auth.LoginInput(input))
	if changed != 0 && s.cache != nil {
		_ = s.cache.Delete(ctx, cacheUserKey(changed))
	}
	if err != nil {
		return nil, SessionTokens{}, err
	}
	tokens, err := appTokens(pair)
	if err != nil {
		return nil, SessionTokens{}, err
	}
	s.usersCacheUser(ctx, &user)
	s.usersCacheProfileUser(ctx, &user)
	s.usersCacheSecurityUser(ctx, &user)
	return &user, tokens, nil
}

// Register creates a local user and either starts a session or requires email verification first.
func (s *Service) Register(ctx context.Context, input RegisterInput) (*RegisterResult, error) {
	username := strings.TrimSpace(input.Username)
	displayName := strings.TrimSpace(input.DisplayName)
	email := strings.TrimSpace(input.Email)
	password := input.Password
	userAgent := input.UserAgent
	ipAddress := normalizeIPAddress(input.IPAddress)

	if displayName == "" || email == "" || password == "" {
		return nil, ErrInvalidCredentials
	}
	if username == "" {
		username = email
	}
	if _, err := s.usersByEmail(ctx, email); err == nil {
		return nil, ErrEmailTaken
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if _, err := s.usersByLogin(ctx, username); err == nil {
		return nil, ErrUsernameTaken
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	credentials := auth.LocalCredentials{
		Username:    username,
		Email:       email,
		Password:    password,
		DisplayName: displayName,
		Active:      true,
	}
	if s.registerRequiresEmailVerification() {
		id, err := s.store().CreateLocal(ctx, s.passwordPolicy(), credentials)
		if err != nil {
			return nil, err
		}
		user, err := s.usersByIDFresh(ctx, id)
		if err != nil {
			return nil, err
		}
		verificationToken, err := s.issueEmailVerification(ctx, user, userAgent, ipAddress)
		if err != nil {
			return nil, err
		}
		return &RegisterResult{
			User:                      user,
			RequiresEmailVerification: true,
			VerificationToken:         verificationToken,
		}, nil
	}
	browser, err := s.browser(s.store())
	if err != nil {
		return nil, err
	}
	id, pair, err := browser.Register(ctx, s.passwordPolicy(), credentials, input.Remember, session.Client{
		UserAgent: userAgent,
		IPAddress: ipAddress,
	})
	if err != nil {
		return nil, err
	}
	tokens, err := appTokens(pair)
	if err != nil {
		return nil, err
	}
	user, err := s.usersByIDFresh(ctx, id)
	if err != nil {
		return nil, err
	}
	return &RegisterResult{User: user, Tokens: &tokens}, nil
}

// RefreshSession rotates the current refresh-backed session and returns new tokens.
func (s *Service) RefreshSession(r web.Context) (_ *User, _ SessionTokens, outErr error) {
	defer s.observe("session_refresh", "na", &outErr)()
	return s.requestSession(r, true)
}

// Logout revokes the current session when one can be identified.
func (s *Service) Logout(r web.Context) (outErr error) {
	defer s.observe("logout", "na", &outErr)()
	if sessionID := s.sessionIDFromRequest(r); sessionID != "" {
		browser, err := s.browser(s.store())
		if err != nil {
			return err
		}
		if id := s.userIDFromRequest(r); id != 0 {
			if err := browser.Revoke(r.Context(), id, sessionID); err != nil {
				return err
			}
		}
	}
	s.ClearSessionCookies(r)
	return nil
}

// LogoutAll revokes every active session for the current user.
func (s *Service) LogoutAll(r web.Context) (outErr error) {
	defer s.observe("logout_all", "na", &outErr)()
	userID := s.userIDFromRequest(r)
	if userID == 0 {
		s.ClearSessionCookies(r)
		return nil
	}
	if err := s.sessionsRevokeAllForUser(r.Context(), userID, time.Now().UTC()); err != nil {
		return err
	}
	s.ClearSessionCookies(r)
	return nil
}

// CreateUser creates a local auth user explicitly through the service layer.
func (s *Service) CreateUser(ctx context.Context, username, email, password, displayName string, active bool) (*User, error) {
	if _, err := s.usersByLogin(ctx, username); err == nil {
		return nil, ErrUsernameTaken
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if _, err := s.usersByEmail(ctx, email); err == nil {
		return nil, ErrEmailTaken
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	id, err := s.store().CreateLocal(ctx, s.passwordPolicy(), auth.LocalCredentials{
		Username:    username,
		Email:       email,
		Password:    password,
		DisplayName: displayName,
		Active:      active,
	})
	if err != nil {
		return nil, err
	}
	return s.usersByIDFresh(ctx, id)
}

// SetPassword replaces a local auth user's password and clears lockout state.
func (s *Service) SetPassword(ctx context.Context, login, password string) (*User, error) {
	user, err := s.usersByLogin(ctx, login)
	if err != nil {
		return nil, err
	}
	if err := s.grants(false, nil).ReplacePassword(ctx, user.ID, password); err != nil {
		return nil, err
	}
	return s.usersByIDFresh(ctx, user.ID)
}

// ChangePassword updates the current user's password and revokes other sessions.
func (s *Service) ChangePassword(r web.Context, currentPassword, newPassword string) (_ *User, outErr error) {
	defer s.observe("password_change", "na", &outErr)()
	userID := s.userIDFromRequest(r)
	currentSessionID := s.sessionIDFromRequest(r)
	if userID == 0 || currentSessionID == "" {
		return nil, ErrUnauthorized
	}
	err := s.grants(false, nil).ChangePassword(r.Context(), userID, currentSessionID, currentPassword, newPassword)
	if errors.Is(err, auth.ErrInvalidGrant) {
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, err
	}
	return s.usersByIDFresh(r.Context(), userID)
}

// UpdateProfile updates the current user's editable account fields.
func (s *Service) UpdateProfile(r web.Context, displayName, email string) (*User, error) {
	userID := s.userIDFromRequest(r)
	if userID == 0 {
		return nil, ErrUnauthorized
	}
	err := s.store().UpdateProfile(r.Context(), userID, displayName, email)
	if errors.Is(err, auth.ErrBrowserUnauthorized) || errors.Is(err, auth.ErrAccountNotFound) {
		return nil, ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	return s.usersByIDFresh(r.Context(), userID)
}

// RequestEmailVerification issues a new email verification grant for the current user.
func (s *Service) RequestEmailVerification(r web.Context) (_ string, outErr error) {
	defer s.observe("email_verification_request", "na", &outErr)()
	userID := s.userIDFromRequest(r)
	if userID == 0 {
		return "", ErrUnauthorized
	}
	user, err := s.usersByIDFresh(r.Context(), userID)
	if err != nil || !user.Active {
		return "", ErrUnauthorized
	}
	if user.EmailVerifiedAt != nil {
		return "", nil
	}
	return s.issueEmailVerification(r.Context(), user, r.Request().UserAgent(), r.RealIP())
}

// RevokeSession revokes one active session owned by the current user.
func (s *Service) RevokeSession(r web.Context, sessionID string) (_ bool, outErr error) {
	defer s.observe("session_revoke", "na", &outErr)()
	userID := s.userIDFromRequest(r)
	if userID == 0 {
		return false, ErrUnauthorized
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return false, ErrUnauthorized
	}
	session, err := s.sessionsByIDFresh(r.Context(), sessionID)
	if err != nil {
		return false, ErrUnauthorized
	}
	if session.UserID != userID {
		return false, ErrUnauthorized
	}
	if err := s.store().Revoke(r.Context(), userID, sessionID); err != nil {
		return false, err
	}
	s.sessionsInvalidateSession(r.Context(), sessionID)
	current := sessionID == s.sessionIDFromRequest(r)
	if current {
		s.ClearSessionCookies(r)
	}
	return current, nil
}

// Sessions lists the active sessions for the current user.
func (s *Service) Sessions(r web.Context) (_ []TokenSession, outErr error) {
	defer s.observe("sessions_list", "na", &outErr)()
	userID := s.userIDFromRequest(r)
	if userID == 0 {
		return nil, ErrUnauthorized
	}
	currentSessionID := s.sessionIDFromRequest(r)
	sessions, err := s.sessionsActiveByUserID(r.Context(), userID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	out := make([]TokenSession, 0, len(sessions))
	for i := range sessions {
		out = append(out, sanitizeSession(&sessions[i], currentSessionID))
	}
	return out, nil
}

// CleanupExpiredSessions removes expired session rows.
func (s *Service) CleanupExpiredSessions(now time.Time) (int64, error) {
	return s.sessionsCleanupExpired(context.Background(), now)
}

// CleanupExpiredPasswordResets removes stale password reset grants.
func (s *Service) CleanupExpiredPasswordResets(now time.Time) (int64, error) {
	return s.store().CleanupExpiredPasswordResets(context.Background(), now)
}

// CleanupExpiredEmailVerifications removes stale email verification grants.
func (s *Service) CleanupExpiredEmailVerifications(now time.Time) (int64, error) {
	return s.store().CleanupExpiredEmailVerifications(context.Background(), now)
}

// CleanupExpiredLoginAttempts removes stale login attempt tracker rows.
func (s *Service) CleanupExpiredLoginAttempts(now time.Time) (int64, error) {
	return s.store().CleanupExpiredLoginAttempts(context.Background(), now)
}

// CleanupExpiredOAuthStates removes stale OAuth callback state rows.
func (s *Service) CleanupExpiredOAuthStates(now time.Time) (int64, error) {
	return s.store().CleanupExpiredOAuthStates(context.Background(), now)
}

// Cleanup is the auth-owned scheduler hook for periodic session retention.
// The scheduler registry should call this instead of reaching into auth
// persistence details directly.
func (s *Service) Cleanup(ctx context.Context) error {
	now := time.Now().UTC()
	if _, err := s.sessionsCleanupExpired(ctx, now); err != nil {
		return err
	}
	if _, err := s.store().CleanupExpiredEmailVerifications(ctx, now); err != nil {
		return err
	}
	if _, err := s.store().CleanupExpiredPasswordResets(ctx, now); err != nil {
		return err
	}
	if _, err := s.store().CleanupExpiredLoginAttempts(ctx, now); err != nil {
		return err
	}
	if s.providers.providers == nil {
		return nil
	}
	_, err := s.store().CleanupExpiredOAuthStates(ctx, now)
	return err
}

// SetSessionCookies writes the access and refresh cookies for the given session.
func (s *Service) SetSessionCookies(r web.Context, tokens SessionTokens) {
	r.SetCookie(s.buildCookie(r, AccessCookieName, tokens.AccessToken, tokens.AccessExpiresAt))
	if strings.TrimSpace(tokens.RefreshToken) != "" {
		r.SetCookie(s.buildCookie(r, RefreshCookieName, tokens.RefreshToken, tokens.RefreshExpiresAt))
	}
}

// ClearSessionCookies clears the generated auth cookies from the response.
func (s *Service) ClearSessionCookies(r web.Context) {
	expired := time.Unix(0, 0).UTC()
	r.SetCookie(s.buildCookie(r, AccessCookieName, "", expired))
	r.SetCookie(s.buildCookie(r, RefreshCookieName, "", expired))
}

// EnsureBootstrapUserFromEnv creates the configured bootstrap user when allowed.
func (s *Service) EnsureBootstrapUserFromEnv() (_ bool, outErr error) {
	defer s.observe("bootstrap", "na", &outErr)()
	username := strings.TrimSpace(env.Get("AUTH_BOOTSTRAP_USERNAME", ""))
	password := env.Get("AUTH_BOOTSTRAP_PASSWORD", "")
	email := strings.TrimSpace(env.Get("AUTH_BOOTSTRAP_EMAIL", ""))
	if username == "" || password == "" {
		return false, nil
	}
	if email == "" {
		email = username + "@local.invalid"
	}
	if !env.IsAppEnvLocal() {
		return false, nil
	}
	created, err := s.store().EnsureLocal(context.Background(), auth.PasswordPolicy{}, auth.LocalCredentials{
		Username:    username,
		Email:       email,
		DisplayName: "Administrator",
		Password:    password,
		Active:      true,
	})
	if isMissingUsersTableError(err) {
		return false, nil
	}
	return created, err
}

// EnsureLocalBootstrapUserFromEnv runs the bootstrap convenience path only in local envs.
func (s *Service) EnsureLocalBootstrapUserFromEnv() (bool, error) {
	if !env.IsAppEnvLocal() {
		return false, fmt.Errorf("auth:bootstrap is available only when APP_ENV=local")
	}
	return s.EnsureBootstrapUserFromEnv()
}

// sanitizeUser limits responses to public profile fields.
func sanitizeUser(user *User) TokenUser {
	return TokenUser{
		ID:              user.ID,
		Username:        user.Username,
		Email:           user.Email,
		DisplayName:     user.DisplayName,
		AvatarURL:       user.AvatarURL,
		Active:          user.Active,
		EmailVerifiedAt: user.EmailVerifiedAt,
		LastLoginAt:     user.LastLoginAt,
		LastSeenAt:      user.LastSeenAt,
		Timezone:        user.Timezone,
		Locale:          user.Locale,
	}
}

// sanitizeSession excludes credentials from device listings.
func sanitizeSession(session *AuthSession, currentSessionID string) TokenSession {
	return TokenSession{
		ID:          session.ID,
		Current:     session.ID == currentSessionID,
		DeviceLabel: deviceLabelFromUserAgent(session.UserAgent),
		ExpiresAt:   session.ExpiresAt,
		LastSeenAt:  session.LastSeenAt,
		UserAgent:   session.UserAgent,
		IPAddress:   session.IPAddress,
		CreatedAt:   session.CreatedAt,
	}
}

// authenticateRequest accepts an existing session or publishes a renewed access cookie.
func (s *Service) authenticateRequest(r web.Context) (*User, error) {
	user, _, err := s.requestSession(r, false)
	return user, err
}

// requestSession leaves database decisions to the library and keeps profile fields in the app.
func (s *Service) requestSession(r web.Context, rotate bool) (*User, SessionTokens, error) {
	browser, err := s.browser(s.store())
	if err != nil {
		return nil, SessionTokens{}, err
	}
	client := session.Client{
		UserAgent: r.Request().UserAgent(),
		IPAddress: normalizeIPAddress(r.RealIP()),
	}
	ctx := r.Context()
	refresh := cookieValue(r, RefreshCookieName)
	var activity ormauth.Activity
	if rotate {
		activity, err = browser.Refresh(ctx, refresh, client)
	} else {
		activity, err = browser.Authenticate(ctx, cookieValue(r, AccessCookieName), refresh, client)
	}
	if err != nil {
		if s.logger != nil {
			log := s.logger.GetWriter()
			log.Debug().Ctx(ctx).Str("component", "Auth").Bool("explicit_refresh", rotate).Msg("auth request rejected")
		}
		if errors.Is(err, auth.ErrBrowserUnauthorized) {
			err = ErrUnauthorized
		}
		return nil, SessionTokens{}, err
	}
	user, err := s.usersByIDProfile(ctx, activity.AccountID)
	if err != nil {
		return nil, SessionTokens{}, err
	}
	user.Active = true
	if activity.IssuedTokens() != nil || user.LastSeenAt == nil || activity.SeenAt.Sub(*user.LastSeenAt) >= lastSeenWriteInterval {
		if err := s.usersPersistLastSeen(ctx, user.ID, activity.SeenAt); err != nil {
			return nil, SessionTokens{}, err
		}
	}
	s.usersTouchProfileLastSeen(ctx, user, activity.SeenAt)
	web.BindContext(r, activity.Context(ctx))
	var tokens SessionTokens
	if pair := activity.IssuedTokens(); pair != nil {
		tokens = SessionTokens{
			SessionID:        activity.SessionID,
			AccessToken:      pair.AccessToken,
			AccessExpiresAt:  pair.AccessExpiresAt,
			RefreshToken:     pair.RefreshToken,
			RefreshExpiresAt: pair.RefreshExpiresAt,
		}
		s.SetSessionCookies(r, tokens)
	}
	return user, tokens, nil
}

// cookieValue treats absent browser credentials as empty input.
func cookieValue(r web.Context, name string) string {
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}

// signer uses the application's configured key for existing and newly issued cookies.
func (s *Service) signer() (*session.AccessTokens, error) {
	key, err := s.jwtSecret()
	if err != nil {
		return nil, err
	}
	return session.NewAccessTokens([]byte(key))
}

// parseAccessToken shares the browser's claim checks for session management.
func (s *Service) parseAccessToken(raw string) (session.Access, error) {
	signer, err := s.signer()
	if err != nil {
		return session.Access{}, err
	}
	return signer.Verify(raw)
}

// sessionIDFromRequest locates the session for the account management routes.
func (s *Service) sessionIDFromRequest(r web.Context) string {
	if cookie, err := r.Cookie(RefreshCookieName); err == nil && strings.TrimSpace(cookie.Value) != "" {
		refresh, err := session.ParseRefreshToken(cookie.Value)
		if err == nil {
			return refresh.SessionID()
		}
	}
	if cookie, err := r.Cookie(AccessCookieName); err == nil && strings.TrimSpace(cookie.Value) != "" {
		if claims, err := s.parseAccessToken(cookie.Value); err == nil {
			return claims.SessionID
		}
	}
	return ""
}

// userIDFromRequest resolves ownership for account operations.
func (s *Service) userIDFromRequest(r web.Context) int64 {
	if cookie, err := r.Cookie(AccessCookieName); err == nil && strings.TrimSpace(cookie.Value) != "" {
		if claims, err := s.parseAccessToken(cookie.Value); err == nil {
			return claims.AccountID
		}
	}
	if sessionID := s.sessionIDFromRequest(r); sessionID != "" {
		session, err := s.sessionsByID(r.Context(), sessionID)
		if err == nil {
			return session.UserID
		}
	}
	return 0
}

// jwtSecret keeps isolated test keys separate from deployment configuration.
func (s *Service) jwtSecret() (string, error) {
	if s.isolatedSigningKey != "" {
		return s.isolatedSigningKey, nil
	}
	secret := strings.TrimSpace(env.Get("API_JWT_SECRET_KEY", ""))
	if secret == "" {
		return "", ErrInvalidConfig
	}
	return secret, nil
}

// accessTTL applies the Project setting AUTH_ACCESS_TOKEN_TTL.
func (s *Service) accessTTL() time.Duration {
	return parseDurationEnv("AUTH_ACCESS_TOKEN_TTL", 15*time.Minute)
}

// refreshTTL applies the Project setting AUTH_SESSION_TTL.
func (s *Service) refreshTTL() time.Duration {
	return parseDurationEnv("AUTH_SESSION_TTL", 24*time.Hour)
}

// rememberSessionTTL applies the Project setting AUTH_REMEMBER_SESSION_TTL.
func (s *Service) rememberSessionTTL() time.Duration {
	return parseDurationEnv("AUTH_REMEMBER_SESSION_TTL", 30*24*time.Hour)
}

// registerRequiresEmailVerification applies the Project setting AUTH_REGISTER_REQUIRES_EMAIL_VERIFICATION.
func (s *Service) registerRequiresEmailVerification() bool {
	return parseBoolEnv("AUTH_REGISTER_REQUIRES_EMAIL_VERIFICATION", false)
}

// passwordMinLength applies the Project setting AUTH_PASSWORD_MIN_LENGTH.
func (s *Service) passwordMinLength() int {
	raw := strings.TrimSpace(env.Get("AUTH_PASSWORD_MIN_LENGTH", ""))
	if raw == "" {
		return 8
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		return 8
	}
	return value
}

// passwordRequireUpper applies the Project setting AUTH_PASSWORD_REQUIRE_UPPER.
func (s *Service) passwordRequireUpper() bool {
	return parseBoolEnv("AUTH_PASSWORD_REQUIRE_UPPER", true)
}

// passwordRequireLower applies the Project setting AUTH_PASSWORD_REQUIRE_LOWER.
func (s *Service) passwordRequireLower() bool {
	return parseBoolEnv("AUTH_PASSWORD_REQUIRE_LOWER", false)
}

// passwordRequireNumber applies the Project setting AUTH_PASSWORD_REQUIRE_NUMBER.
func (s *Service) passwordRequireNumber() bool {
	return parseBoolEnv("AUTH_PASSWORD_REQUIRE_NUMBER", false)
}

// passwordRequireSymbol applies the Project setting AUTH_PASSWORD_REQUIRE_SYMBOL.
func (s *Service) passwordRequireSymbol() bool {
	return parseBoolEnv("AUTH_PASSWORD_REQUIRE_SYMBOL", true)
}

// passwordResetTTL applies the Project setting AUTH_PASSWORD_RESET_TTL.
func (s *Service) passwordResetTTL() time.Duration {
	return parseDurationEnv("AUTH_PASSWORD_RESET_TTL", time.Hour)
}

// emailVerificationTTL applies the Project setting AUTH_EMAIL_VERIFICATION_TTL.
func (s *Service) emailVerificationTTL() time.Duration {
	return parseDurationEnv("AUTH_EMAIL_VERIFICATION_TTL", 24*time.Hour)
}

// sessionIdleTTL applies the Project setting AUTH_SESSION_IDLE_TTL.
func (s *Service) sessionIdleTTL() time.Duration {
	return parseDurationEnv("AUTH_SESSION_IDLE_TTL", 2*time.Hour)
}

// loginLockoutAttempts applies the Project setting AUTH_LOGIN_LOCKOUT_ATTEMPTS.
func (s *Service) loginLockoutAttempts() int {
	return parseIntEnv("AUTH_LOGIN_LOCKOUT_ATTEMPTS", 5)
}

// loginLockoutDuration applies the Project setting AUTH_LOGIN_LOCKOUT_DURATION.
func (s *Service) loginLockoutDuration() time.Duration {
	return parseDurationEnv("AUTH_LOGIN_LOCKOUT_DURATION", 15*time.Minute)
}

// loginRateLimitAttempts applies the Project setting AUTH_LOGIN_RATE_LIMIT_ATTEMPTS.
func (s *Service) loginRateLimitAttempts() int {
	return parseIntEnv("AUTH_LOGIN_RATE_LIMIT_ATTEMPTS", 10)
}

// loginRateLimitDuration applies the Project setting AUTH_LOGIN_RATE_LIMIT_DURATION.
func (s *Service) loginRateLimitDuration() time.Duration {
	return parseDurationEnv("AUTH_LOGIN_RATE_LIMIT_DURATION", 15*time.Minute)
}

// buildCookie shares cookie policy across issue and expiry.
func (s *Service) buildCookie(r web.Context, name, value string, expiresAt time.Time) *http.Cookie {
	now := time.Now().UTC()
	maxAge := int(expiresAt.Sub(now).Seconds())
	if value == "" || !expiresAt.After(now) {
		maxAge = -1
	}
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   resolveCookieSecure(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  expiresAt.UTC(),
		MaxAge:   maxAge,
	}
}

// resolveCookieSecure applies the configured transport policy.
func resolveCookieSecure(r web.Context) bool {
	switch str.Of(env.Get("AUTH_COOKIE_SECURE", "auto")).TrimSpace().ToLower().String() {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	default:
		return strings.EqualFold(strings.TrimSpace(r.Scheme()), "https")
	}
}

// parseDurationEnv keeps whitespace-tolerant positive-duration policy consistent across Auth settings.
func parseDurationEnv(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(env.Get(key, ""))
	if raw == "" {
		return fallback
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value <= 0 {
		return fallback
	}
	return value
}

// parseIntEnv keeps whitespace-tolerant positive-integer policy consistent across Auth settings.
func parseIntEnv(key string, fallback int) int {
	raw := strings.TrimSpace(env.Get(key, ""))
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		return fallback
	}
	return value
}

// parseBoolEnv preserves the documented yes/on aliases that strconv-backed environment getters do not accept.
func parseBoolEnv(key string, fallback bool) bool {
	raw := str.Of(env.Get(key, "")).TrimSpace().ToLower().String()
	switch raw {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

// passwordPolicy shares the configured rules across enrollment and password changes.
func (s *Service) passwordPolicy() auth.PasswordPolicy {
	return auth.PasswordPolicy{
		MinLength:     s.passwordMinLength(),
		RequireUpper:  s.passwordRequireUpper(),
		RequireLower:  s.passwordRequireLower(),
		RequireNumber: s.passwordRequireNumber(),
		RequireSymbol: s.passwordRequireSymbol(),
	}
}

// hashOpaqueToken keeps raw credentials out of persisted lookups.
func hashOpaqueToken(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// normalizeIPAddress normalizes peer addresses for activity records.
func normalizeIPAddress(value string) string {
	raw := strings.TrimSpace(value)
	if raw == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(raw)
	if err == nil && host != "" {
		return strings.TrimSpace(host)
	}
	return raw
}

// exposePasswordResetToken limits reset previews to configured environments.
func exposePasswordResetToken() bool {
	return env.IsAppEnvLocal() || parseBoolEnv("AUTH_PASSWORD_RESET_RETURN_TOKEN", false)
}

// exposeEmailVerificationToken limits verification previews to configured environments.
func exposeEmailVerificationToken() bool {
	return env.IsAppEnvLocal() || parseBoolEnv("AUTH_EMAIL_VERIFICATION_RETURN_TOKEN", false)
}

// deviceLabelFromUserAgent supplies a display label for session listings.
func deviceLabelFromUserAgent(userAgent string) string {
	raw := strings.TrimSpace(userAgent)
	if raw == "" {
		return "Unknown device"
	}
	platform := "Device"
	switch {
	case strings.Contains(raw, "iPhone"):
		platform = "iPhone"
	case strings.Contains(raw, "iPad"):
		platform = "iPad"
	case strings.Contains(raw, "Android"):
		platform = "Android"
	case strings.Contains(raw, "Macintosh"):
		platform = "Mac"
	case strings.Contains(raw, "Windows"):
		platform = "Windows"
	case strings.Contains(raw, "Linux"):
		platform = "Linux"
	}
	browser := "Browser"
	switch {
	case strings.Contains(raw, "Edg/"):
		browser = "Edge"
	case strings.Contains(raw, "Chrome/"):
		browser = "Chrome"
	case strings.Contains(raw, "Firefox/"):
		browser = "Firefox"
	case strings.Contains(raw, "Safari/") && strings.Contains(raw, "Version/"):
		browser = "Safari"
	case strings.HasPrefix(raw, "curl/"):
		browser = "curl"
	case strings.HasPrefix(raw, "Go-http-client/"):
		browser = "Go HTTP client"
	}
	return strings.TrimSpace(platform + " · " + browser)
}

// invalidPasswordHash identifies legacy provider-only accounts.
const invalidPasswordHash = "$2a$10$7EqJtq98hPqEX7fNZaFWoOHi9r4XN0S7MsOoJ162i3A1Q9nX6F6e6"

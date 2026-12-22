//go:build integration

package authapp

import (
	"context"
	"strings"
	"time"

	"goforj.dev/cache"
	"goforj.dev/orm"
)

// usersByID loads a user by primary key.
func (s *Service) usersByID(ctx context.Context, id int64) (*User, error) {
	if s.cache != nil {
		if snapshot, ok, err := cache.Get[cachedUser](ctx, s.cache, cacheUserKey(id)); err == nil && ok {
			return hydrateUser(snapshot), nil
		}
	}
	return s.usersByIDFresh(ctx, id)
}

// usersActive reports the current account active flag without hydrating the full user row.
func (s *Service) usersActive(ctx context.Context, id int64) (bool, error) {
	if s.cache != nil {
		if snapshot, ok, err := cache.Get[cachedSecurityUser](ctx, s.cache, cacheUserSecurityKey(id)); err == nil && ok {
			return snapshot.Active, nil
		}
	}
	return s.usersActiveFresh(ctx, id)
}

// usersActiveFresh reports the current account active flag directly from the database.
func (s *Service) usersActiveFresh(ctx context.Context, id int64) (bool, error) {
	snapshot, err := s.db.Query[User]().WhereID(id).Report[cachedSecurityUser]().First(ctx)
	if err != nil {
		return false, err
	}
	user := &User{ID: snapshot.ID, Active: snapshot.Active}
	s.usersCacheSecurityUser(ctx, user)
	return user.Active, nil
}

// usersCreate inserts a new user row.
func (s *Service) usersCreate(ctx context.Context, user *User) error {
	conn := s.db.Query[User]()
	now := time.Now().UTC()
	user.Username = strings.TrimSpace(user.Username)
	user.Email = strings.TrimSpace(user.Email)
	user.DisplayName = strings.TrimSpace(user.DisplayName)
	user.AvatarURL = strings.TrimSpace(user.AvatarURL)
	user.Timezone = strings.TrimSpace(user.Timezone)
	user.Locale = strings.TrimSpace(user.Locale)
	user.CreatedAt = now
	user.UpdatedAt = now
	if err := conn.Insert(ctx, user); err != nil {
		return err
	}
	s.usersCacheUser(ctx, user)
	s.usersCacheProfileUser(ctx, user)
	s.usersCacheSecurityUser(ctx, user)
	return nil
}

// usersSave updates an existing user row.
func (s *Service) usersSave(ctx context.Context, user *User) error {
	user.Username = strings.TrimSpace(user.Username)
	user.Email = strings.TrimSpace(user.Email)
	user.DisplayName = strings.TrimSpace(user.DisplayName)
	user.AvatarURL = strings.TrimSpace(user.AvatarURL)
	user.Timezone = strings.TrimSpace(user.Timezone)
	user.Locale = strings.TrimSpace(user.Locale)
	user.UpdatedAt = time.Now().UTC()
	if err := s.db.Query[User]().Save(ctx, user); err != nil {
		return err
	}
	s.usersCacheUser(ctx, user)
	s.usersCacheProfileUser(ctx, user)
	s.usersCacheSecurityUser(ctx, user)
	return nil
}

// sessionsCreate inserts a newly issued session with its application-assigned key.
func (s *Service) sessionsCreate(ctx context.Context, session *AuthSession) error {
	now := time.Now().UTC()
	session.CreatedAt = now
	session.UpdatedAt = now
	if err := s.db.Query[AuthSession]().Insert(ctx, session); err != nil {
		return err
	}
	s.sessionsCacheSession(ctx, session)
	return nil
}

// sessionsSave updates an existing session without recreating a removed row.
func (s *Service) sessionsSave(ctx context.Context, session *AuthSession) error {
	session.UpdatedAt = time.Now().UTC()
	if err := s.db.Query[AuthSession]().Save(ctx, session); err != nil {
		return err
	}
	s.sessionsCacheSession(ctx, session)
	return nil
}

// sessionsRevoke marks a single session as revoked.
func (s *Service) sessionsRevoke(ctx context.Context, id string, revokedAt time.Time) error {
	conn := s.db.Query[AuthSession]()
	if _, err := conn.
		Filter(
			AuthSessions().ID.Eq(id),
			AuthSessions().RevokedAt.IsNull(),
		).
		Update(ctx, orm.Changes(AuthSessions().RevokedAt.Set(revokedAt.UTC()), AuthSessions().UpdatedAt.Set(revokedAt.UTC()), AuthSessions().LastSeenAt.Set(revokedAt.UTC()))); err != nil {
		return err
	}
	s.sessionsInvalidateSession(ctx, id)
	return nil
}

// attemptsByScopeIdentifierIP loads one login attempt tracker.
func (s *Service) attemptsByScopeIdentifierIP(ctx context.Context, scope, identifier, ipAddress string) (*LoginAttempt, error) {
	conn := s.db.Query[LoginAttempt]()
	attempt, err := conn.
		Filter(
			LoginAttempts().Scope.Eq(scope),
			LoginAttempts().Identifier.Eq(identifier),
			LoginAttempts().IPAddress.Eq(ipAddress),
		).
		First(ctx)
	if err != nil {
		return nil, err
	}
	return &attempt, nil
}

// attemptsSave inserts or updates a login attempt tracker row.
func (s *Service) attemptsSave(ctx context.Context, attempt *LoginAttempt) error {
	now := time.Now().UTC()
	if attempt.CreatedAt.IsZero() {
		attempt.CreatedAt = now
	}
	attempt.UpdatedAt = now
	return s.db.Query[LoginAttempt]().Save(ctx, attempt)
}

// resetsSave inserts or updates a password reset row.
func (s *Service) resetsSave(ctx context.Context, reset *PasswordResetToken) error {
	now := time.Now().UTC()
	if reset.CreatedAt.IsZero() {
		reset.CreatedAt = now
	}
	reset.UpdatedAt = now
	return s.db.Query[PasswordResetToken]().Save(ctx, reset)
}

// resetsActiveByTokenHash loads an unused, unexpired password reset grant by token hash.
func (s *Service) resetsActiveByTokenHash(ctx context.Context, tokenHash string, now time.Time) (*PasswordResetToken, error) {
	conn := s.db.Query[PasswordResetToken]()
	reset, err := conn.
		Filter(
			PasswordResetTokens().TokenHash.Eq(tokenHash),
			PasswordResetTokens().UsedAt.IsNull(),
			PasswordResetTokens().ExpiresAt.Gt(now.UTC()),
		).
		First(ctx)
	if err != nil {
		return nil, err
	}
	return &reset, nil
}

// oauthStatesSave inserts or updates an OAuth state row.
func (s *Service) oauthStatesSave(ctx context.Context, state *OAuthStateToken) error {
	now := time.Now().UTC()
	if state.CreatedAt.IsZero() {
		state.CreatedAt = now
	}
	state.UpdatedAt = now
	return s.db.Query[OAuthStateToken]().Save(ctx, state)
}

// oauthStatesActiveByProviderState loads one unused, unexpired OAuth state row.
func (s *Service) oauthStatesActiveByProviderState(ctx context.Context, provider, state string, now time.Time) (*OAuthStateToken, error) {
	conn := s.db.Query[OAuthStateToken]()
	row, err := conn.
		Filter(
			OAuthStateTokens().Provider.Eq(provider),
			OAuthStateTokens().State.Eq(state),
			OAuthStateTokens().UsedAt.IsNull(),
			OAuthStateTokens().ExpiresAt.Gt(now.UTC()),
		).
		First(ctx)
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// verificationsSave inserts or updates an email verification row.
func (s *Service) verificationsSave(ctx context.Context, token *EmailVerificationToken) error {
	now := time.Now().UTC()
	if token.CreatedAt.IsZero() {
		token.CreatedAt = now
	}
	token.UpdatedAt = now
	return s.db.Query[EmailVerificationToken]().Save(ctx, token)
}

// verificationsActiveByTokenHash loads an unused, unexpired email verification grant by token hash.
func (s *Service) verificationsActiveByTokenHash(ctx context.Context, tokenHash string, now time.Time) (*EmailVerificationToken, error) {
	conn := s.db.Query[EmailVerificationToken]()
	token, err := conn.
		Filter(
			EmailVerificationTokens().TokenHash.Eq(tokenHash),
			EmailVerificationTokens().UsedAt.IsNull(),
			EmailVerificationTokens().ExpiresAt.Gt(now.UTC()),
		).
		First(ctx)
	if err != nil {
		return nil, err
	}
	return &token, nil
}

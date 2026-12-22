package authapp

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"time"

	"goforj.dev/cache"
	"goforj.dev/orm"
	"goforj.dev/str/v3"
)

const authCacheTTL = 5 * time.Minute
const authSecurityCacheTTL = authCacheTTL

// User is the generated local-auth account model.
//
//orm:columns
type User struct {
	ID                      int64                    `db:"id" json:"id"`
	Username                string                   `db:"username" json:"username"`
	Email                   string                   `db:"email" json:"email"`
	DisplayName             string                   `db:"display_name" json:"display_name"`
	AvatarURL               string                   `db:"avatar_url" json:"avatar_url"`
	PasswordHash            string                   `db:"password_hash" json:"-"`
	Active                  bool                     `db:"active" json:"active"`
	FailedLoginAttempts     int                      `db:"failed_login_attempts" json:"failed_login_attempts"`
	EmailVerifiedAt         *time.Time               `db:"email_verified_at" json:"email_verified_at"`
	LastLoginAt             *time.Time               `db:"last_login_at" json:"last_login_at"`
	LastSeenAt              *time.Time               `db:"last_seen_at" json:"last_seen_at"`
	LockedUntil             *time.Time               `db:"locked_until" json:"locked_until"`
	Timezone                string                   `db:"timezone" json:"timezone"`
	Locale                  string                   `db:"locale" json:"locale"`
	CreatedAt               time.Time                `db:"created_at" json:"created_at"`
	UpdatedAt               time.Time                `db:"updated_at" json:"updated_at"`
	AuthSessions            []AuthSession            `json:"-"`
	EmailVerificationTokens []EmailVerificationToken `json:"-"`
	PasswordResetTokens     []PasswordResetToken     `json:"-"`
	AuthIdentities          []AuthIdentity           `json:"-"`
	OAuthStateTokens        []OAuthStateToken        `json:"-"`
}

// TableName returns the database table name for users.
func (*User) TableName() string {
	return "users"
}

type cachedUser struct {
	ID                  int64      `json:"id"`
	Username            string     `json:"username"`
	Email               string     `json:"email"`
	DisplayName         string     `json:"display_name"`
	AvatarURL           string     `json:"avatar_url"`
	PasswordHash        string     `json:"password_hash"`
	Active              bool       `json:"active"`
	FailedLoginAttempts int        `json:"failed_login_attempts"`
	EmailVerifiedAt     *time.Time `json:"email_verified_at"`
	LastLoginAt         *time.Time `json:"last_login_at"`
	LastSeenAt          *time.Time `json:"last_seen_at"`
	LockedUntil         *time.Time `json:"locked_until"`
	Timezone            string     `json:"timezone"`
	Locale              string     `json:"locale"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

type cachedProfileUser struct {
	ID              int64      `json:"id"`
	Username        string     `json:"username"`
	Email           string     `json:"email"`
	DisplayName     string     `json:"display_name"`
	AvatarURL       string     `json:"avatar_url"`
	EmailVerifiedAt *time.Time `json:"email_verified_at"`
	LastLoginAt     *time.Time `json:"last_login_at"`
	LastSeenAt      *time.Time `json:"last_seen_at"`
	Timezone        string     `json:"timezone"`
	Locale          string     `json:"locale"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type cachedSecurityUser struct {
	ID     int64 `json:"id"`
	Active bool  `json:"active"`
}

// usersByIDProfile loads a user profile payload suitable for cached request-auth reads.
func (s *Service) usersByIDProfile(ctx context.Context, id int64) (*User, error) {
	if s.cache != nil {
		if snapshot, ok, err := cache.Get[cachedProfileUser](ctx, s.cache, cacheUserProfileKey(id)); err == nil && ok {
			return hydrateProfileUser(snapshot), nil
		}
	}
	return s.usersByIDProfileFresh(ctx, id)
}

// usersByIDFresh loads a user by primary key directly from the database.
func (s *Service) usersByIDFresh(ctx context.Context, id int64) (*User, error) {
	conn := s.db.Primary().Query[User]()
	user, err := conn.ByID(ctx, id)
	if err != nil {
		return nil, err
	}
	s.usersCacheUser(ctx, &user)
	s.usersCacheProfileUser(ctx, &user)
	s.usersCacheSecurityUser(ctx, &user)
	return &user, nil
}

// usersByIDProfileFresh loads a user profile payload directly from the database.
func (s *Service) usersByIDProfileFresh(ctx context.Context, id int64) (*User, error) {
	snapshot, err := s.db.Query[User]().WhereID(id).Report[cachedProfileUser]().First(ctx)
	if err != nil {
		return nil, err
	}
	user := hydrateProfileUser(snapshot)
	s.usersCacheProfileUser(ctx, user)
	return user, nil
}

// usersByLogin resolves a user by normalized username or email.
func (s *Service) usersByLogin(ctx context.Context, login string) (*User, error) {
	conn := s.db.Query[User]()
	normalized := str.Of(login).TrimSpace().ToLower().String()
	if normalized == "" {
		return nil, sql.ErrNoRows
	}
	user, err := conn.
		Filter(Users().Username.Lower().Eq(normalized).Or(Users().Email.Lower().Eq(normalized))).
		First(ctx)
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// usersByEmail loads a user by normalized email address.
func (s *Service) usersByEmail(ctx context.Context, email string) (*User, error) {
	conn := s.db.Query[User]()
	normalized := str.Of(email).TrimSpace().ToLower().String()
	if normalized == "" {
		return nil, sql.ErrNoRows
	}
	user, err := conn.
		Filter(Users().Email.Lower().Eq(normalized)).
		First(ctx)
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// requestProfile returns current activity to the caller while the cached
// timestamp tracks the last database write. Advancing it on every hit would
// postpone persistence indefinitely under steady traffic.
func (s *Service) requestProfile(ctx context.Context, id int64, seen time.Time, renewed bool) (*User, error) {
	user, err := s.usersByIDProfile(ctx, id)
	if err != nil {
		return nil, err
	}
	user.Active = true
	persist := renewed || user.LastSeenAt == nil || seen.Sub(*user.LastSeenAt) >= lastSeenWriteInterval
	user.LastSeenAt = &seen
	if persist {
		if err := s.usersPersistLastSeen(ctx, id, seen); err != nil {
			return nil, err
		}
		s.usersCacheProfileUser(ctx, user)
	}
	return user, nil
}

// usersPersistLastSeen writes only the user activity timestamp columns.
func (s *Service) usersPersistLastSeen(ctx context.Context, userID int64, seenAt time.Time) error {
	conn := s.db.Query[User]()
	seenAt = seenAt.UTC()
	_, err := conn.
		WhereID(userID).
		Update(ctx, orm.Changes(Users().LastSeenAt.Set(seenAt), Users().UpdatedAt.Set(seenAt)))
	return err
}

// cacheUserKey separates full account snapshots from profile and security caches.
func cacheUserKey(userID int64) string {
	return "auth:user:" + strconv.FormatInt(userID, 10)
}

// cacheUserProfileKey isolates profile snapshots from password and account security facts.
func cacheUserProfileKey(userID int64) string {
	return "auth:user:profile:" + strconv.FormatInt(userID, 10)
}

// cacheUserSecurityKey isolates active-account checks from cached profile data.
func cacheUserSecurityKey(userID int64) string {
	return "auth:user:security:" + strconv.FormatInt(userID, 10)
}

// snapshotUser retains the password hash for internal authentication cache reads.
func snapshotUser(user *User) cachedUser {
	return cachedUser{
		ID:                  user.ID,
		Username:            user.Username,
		Email:               user.Email,
		DisplayName:         user.DisplayName,
		AvatarURL:           user.AvatarURL,
		PasswordHash:        user.PasswordHash,
		Active:              user.Active,
		FailedLoginAttempts: user.FailedLoginAttempts,
		EmailVerifiedAt:     user.EmailVerifiedAt,
		LastLoginAt:         user.LastLoginAt,
		LastSeenAt:          user.LastSeenAt,
		LockedUntil:         user.LockedUntil,
		Timezone:            user.Timezone,
		Locale:              user.Locale,
		CreatedAt:           user.CreatedAt,
		UpdatedAt:           user.UpdatedAt,
	}
}

// hydrateUser restores the internal account snapshot without exposing it through public JSON.
func hydrateUser(snapshot cachedUser) *User {
	return &User{
		ID:                  snapshot.ID,
		Username:            snapshot.Username,
		Email:               snapshot.Email,
		DisplayName:         snapshot.DisplayName,
		AvatarURL:           snapshot.AvatarURL,
		PasswordHash:        snapshot.PasswordHash,
		Active:              snapshot.Active,
		FailedLoginAttempts: snapshot.FailedLoginAttempts,
		EmailVerifiedAt:     snapshot.EmailVerifiedAt,
		LastLoginAt:         snapshot.LastLoginAt,
		LastSeenAt:          snapshot.LastSeenAt,
		LockedUntil:         snapshot.LockedUntil,
		Timezone:            snapshot.Timezone,
		Locale:              snapshot.Locale,
		CreatedAt:           snapshot.CreatedAt,
		UpdatedAt:           snapshot.UpdatedAt,
	}
}

// snapshotProfileUser excludes authentication secrets and mutable security facts from profile caching.
func snapshotProfileUser(user *User) cachedProfileUser {
	return cachedProfileUser{
		ID:              user.ID,
		Username:        user.Username,
		Email:           user.Email,
		DisplayName:     user.DisplayName,
		AvatarURL:       user.AvatarURL,
		EmailVerifiedAt: user.EmailVerifiedAt,
		LastLoginAt:     user.LastLoginAt,
		LastSeenAt:      user.LastSeenAt,
		Timezone:        user.Timezone,
		Locale:          user.Locale,
		CreatedAt:       user.CreatedAt,
		UpdatedAt:       user.UpdatedAt,
	}
}

// hydrateProfileUser restores only fields permitted in cached profile reads.
func hydrateProfileUser(snapshot cachedProfileUser) *User {
	return &User{
		ID:              snapshot.ID,
		Username:        snapshot.Username,
		Email:           snapshot.Email,
		DisplayName:     snapshot.DisplayName,
		AvatarURL:       snapshot.AvatarURL,
		EmailVerifiedAt: snapshot.EmailVerifiedAt,
		LastLoginAt:     snapshot.LastLoginAt,
		LastSeenAt:      snapshot.LastSeenAt,
		Timezone:        snapshot.Timezone,
		Locale:          snapshot.Locale,
		CreatedAt:       snapshot.CreatedAt,
		UpdatedAt:       snapshot.UpdatedAt,
	}
}

// usersCacheUser refreshes the internal account snapshot after successful persistence.
func (s *Service) usersCacheUser(ctx context.Context, user *User) {
	if user == nil || user.ID == 0 {
		return
	}
	_ = cache.Set(ctx, s.cache, cacheUserKey(user.ID), snapshotUser(user), authCacheTTL)
}

// usersCacheProfileUser refreshes display data without caching authentication secrets.
func (s *Service) usersCacheProfileUser(ctx context.Context, user *User) {
	if user == nil || user.ID == 0 {
		return
	}
	_ = cache.Set(ctx, s.cache, cacheUserProfileKey(user.ID), snapshotProfileUser(user), authCacheTTL)
}

// usersCacheSecurityUser refreshes account activation state after successful persistence.
func (s *Service) usersCacheSecurityUser(ctx context.Context, user *User) {
	if user == nil || user.ID == 0 {
		return
	}
	_ = cache.Set(ctx, s.cache, cacheUserSecurityKey(user.ID), cachedSecurityUser{
		ID:     user.ID,
		Active: user.Active,
	}, authSecurityCacheTTL)
}

// isMissingUsersTableError allows bootstrap to wait for initial schema installation.
func isMissingUsersTableError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such table") ||
		strings.Contains(msg, "doesn't exist") ||
		strings.Contains(msg, "undefined table") ||
		strings.Contains(msg, "relation") && strings.Contains(msg, "does not exist")
}

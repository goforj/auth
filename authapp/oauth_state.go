package authapp

import (
	"time"
)

// OAuthStateToken stores one in-flight OAuth state for login or account linking.
//
//orm:columns
type OAuthStateToken struct {
	ID           int64      `db:"id" json:"id"`
	Provider     string     `db:"provider" json:"provider"`
	State        string     `db:"state" json:"state"`
	CodeVerifier string     `db:"code_verifier" json:"-"`
	Nonce        string     `db:"nonce" json:"-"`
	LinkUserID   *int64     `db:"link_user_id" json:"link_user_id"`
	RedirectTo   string     `db:"redirect_to" json:"redirect_to"`
	ExpiresAt    time.Time  `db:"expires_at" json:"expires_at"`
	UsedAt       *time.Time `db:"used_at" json:"used_at"`
	CreatedAt    time.Time  `db:"created_at" json:"created_at"`
	UpdatedAt    time.Time  `db:"updated_at" json:"updated_at"`
	User         *User      `json:"-"`
}

// TableName returns the database table name for OAuth state rows.
func (*OAuthStateToken) TableName() string {
	return "auth_oauth_states"
}

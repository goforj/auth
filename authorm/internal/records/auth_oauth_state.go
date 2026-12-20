package records

import "time"

// AuthOAuthState maps one row of auth_oauth_states.
//
//orm:columns
type AuthOAuthState struct {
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

// TableName identifies the database table for generation.
func (AuthOAuthState) TableName() string { return "auth_oauth_states" }

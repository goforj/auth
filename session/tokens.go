package session

import "time"

// TokenPair contains only credentials issued by a committed browser session transition.
// An empty refresh token preserves the browser's current canonical refresh credential.
type TokenPair struct {
	AccessToken      string `json:"-"`
	RefreshToken     string `json:"-"`
	AccessExpiresAt  time.Time
	RefreshExpiresAt time.Time
}

// String keeps browser bearer credentials out of ordinary diagnostics.
func (TokenPair) String() string { return "[redacted browser credentials]" }

// GoString keeps browser bearer credentials out of Go-syntax diagnostics.
func (tokens TokenPair) GoString() string { return tokens.String() }

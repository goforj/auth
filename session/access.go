// Package session issues and verifies browser session credentials compatible with GoForj.
package session

import (
	"errors"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// ErrInvalidAccess indicates that a credential cannot establish the claimed account and session.
var ErrInvalidAccess = errors.New("auth: invalid access token")

// Access contains the signed identity and expiry of a short-lived access credential.
type Access struct {
	AccountID int64
	SessionID string
	Username  string
	ExpiresAt time.Time
}

// AccessTokens signs and verifies the access credentials of one application.
type AccessTokens struct {
	key []byte
}

// NewAccessTokens uses the application's existing signing key so a deployment can accept prior sessions.
func NewAccessTokens(key []byte) (*AccessTokens, error) {
	if len(key) == 0 {
		return nil, errors.New("auth: empty access signing key")
	}
	return &AccessTokens{key: append([]byte(nil), key...)}, nil
}

type accessClaims struct {
	AccountID int64  `json:"uid"`
	SessionID string `json:"sid"`
	Username  string `json:"usr"`
	jwt.RegisteredClaims
}

// Sign creates a GoForj HS256 token for an account and its persisted session.
func (tokens *AccessTokens) Sign(access Access) (string, error) {
	if len(tokens.key) == 0 || access.AccountID <= 0 || !validSessionID(access.SessionID) || access.ExpiresAt.IsZero() {
		return "", ErrInvalidAccess
	}
	claims := accessClaims{
		AccountID: access.AccountID,
		SessionID: access.SessionID,
		Username:  access.Username,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   strconv.FormatInt(access.AccountID, 10),
			ExpiresAt: jwt.NewNumericDate(access.ExpiresAt.UTC()),
			IssuedAt:  jwt.NewNumericDate(time.Now().UTC()),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(tokens.key)
}

// Verify checks the signature, expiry and account binding. The caller must also check the persisted session and account.
func (tokens *AccessTokens) Verify(encoded string) (Access, error) {
	if len(tokens.key) == 0 {
		return Access{}, ErrInvalidAccess
	}
	var claims accessClaims
	_, err := jwt.ParseWithClaims(encoded, &claims, func(*jwt.Token) (any, error) {
		return tokens.key, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithExpirationRequired())
	if err != nil || claims.AccountID <= 0 || !validSessionID(claims.SessionID) || claims.Subject != strconv.FormatInt(claims.AccountID, 10) {
		return Access{}, ErrInvalidAccess
	}
	return Access{AccountID: claims.AccountID, SessionID: claims.SessionID, Username: claims.Username, ExpiresAt: claims.ExpiresAt.Time.UTC()}, nil
}

// validSessionID accepts the URL-safe alphabet used by generated session identifiers.
func validSessionID(value string) bool {
	if value == "" {
		return false
	}
	for _, c := range value {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// String keeps the signing key out of ordinary diagnostic output.
func (AccessTokens) String() string { return "[redacted access signing key]" }

// GoString keeps the signing key out of Go-syntax diagnostic output.
func (tokens AccessTokens) GoString() string { return tokens.String() }

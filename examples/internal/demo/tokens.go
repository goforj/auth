package demo

import (
	"crypto/rand"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/session"
)

// Signer creates a disposable signing key. A deployed application loads its persistent key here.
func Signer() (*session.AccessTokens, error) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}
	return session.NewAccessTokens(key[:])
}

// Tokens signs the short-lived access token for a committed login and pairs it with its refresh credential.
func Tokens(signer *session.AccessTokens, login auth.LoginResult, ttl time.Duration) (session.TokenPair, error) {
	expires := time.Now().Add(ttl)
	access, err := signer.Sign(session.Access{
		AccountID: login.AccountID, SessionID: login.Refresh.SessionID(),
		Username: login.Username, ExpiresAt: expires,
	})
	if err != nil {
		return session.TokenPair{}, err
	}
	return session.TokenPair{
		AccessToken: access, AccessExpiresAt: expires,
		RefreshToken: login.Refresh.Encode(), RefreshExpiresAt: login.ExpiresAt,
	}, nil
}

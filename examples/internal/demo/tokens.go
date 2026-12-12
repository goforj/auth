package demo

import (
	"crypto/rand"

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

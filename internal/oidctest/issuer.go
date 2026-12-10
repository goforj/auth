// Package oidctest supplies a local HTTPS issuer for protocol and storage tests.
package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Issuer keeps signed identity claims and discovery metadata under test control.
type Issuer struct {
	Server        *httptest.Server
	Key           *rsa.PrivateKey
	KeysKey       *rsa.PrivateKey
	KeyID         string
	KeyCalls      atomic.Int64
	Claims        jwt.MapClaims
	Metadata      map[string]any
	TokenResponse map[string]any
	TokenCalls    atomic.Int64
	UserInfoCalls atomic.Int64
	TokenForm     url.Values
	Authorization string
	Token         string
}

// New serves discovery, signing keys, and an authorization-code token exchange over TLS.
func New(t testing.TB) *Issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &Issuer{Key: key, KeysKey: key, KeyID: "test-key", TokenResponse: map[string]any{}}
	issuer.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/token" && r.Header.Get("Authorization") != "" {
			t.Error("client credential sent outside token endpoint")
		}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(issuer.Metadata)
		case "/keys":
			issuer.KeyCalls.Add(1)
			json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kid": issuer.KeyID, "kty": "RSA", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(issuer.KeysKey.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(issuer.KeysKey.E)).Bytes())}}})
		case "/token":
			issuer.TokenCalls.Add(1)
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			issuer.TokenForm = r.PostForm
			issuer.Authorization = r.Header.Get("Authorization")
			encoded := issuer.Token
			if encoded == "" {
				token := jwt.NewWithClaims(jwt.SigningMethodRS256, issuer.Claims)
				token.Header["kid"] = issuer.KeyID
				var err error
				encoded, err = token.SignedString(issuer.Key)
				if err != nil {
					t.Error(err)
					w.WriteHeader(500)
					return
				}
			}
			response := map[string]any{"access_token": "oidc-access", "refresh_token": "oidc-refresh", "token_type": "Bearer", "id_token": encoded}
			for name, value := range issuer.TokenResponse {
				response[name] = value
			}
			json.NewEncoder(w).Encode(response)
		case "/userinfo":
			issuer.UserInfoCalls.Add(1)
			t.Error("OIDC identity resolution fetched UserInfo")
			w.WriteHeader(http.StatusInternalServerError)
		default:
			t.Errorf("unexpected issuer path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(issuer.Server.Close)
	issuer.Metadata = map[string]any{"issuer": issuer.Server.URL, "authorization_endpoint": issuer.Server.URL + "/authorize", "token_endpoint": issuer.Server.URL + "/token", "jwks_uri": issuer.Server.URL + "/keys", "userinfo_endpoint": issuer.Server.URL + "/userinfo", "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"}}
	issuer.Claims = jwt.MapClaims{"iss": issuer.Server.URL, "aud": "client", "sub": "same-subject", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Add(-time.Minute).Unix(), "nonce": "nonce", "email": " ALICE@EXAMPLE.COM ", "email_verified": true, "preferred_username": "alice", "name": "Alice", "picture": "https://images.example/alice.png"}
	return issuer
}

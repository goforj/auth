package main

import (
	"crypto/rand"
	"crypto/rsa"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// slackDiscovery captures https://slack.com/.well-known/openid-configuration on 2026-12-10.
//
//go:embed discovery.json
var slackDiscovery string

// slackFixture restricts the offline demonstration to three exact Slack endpoint requests.
// It never opens a connection or changes TLS verification.
type slackFixture struct {
	key   *rsa.PrivateKey
	nonce string
}

// newSlackFixture generates an ephemeral key that is trusted only by this demonstration's JWKS.
func newSlackFixture() (*slackFixture, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &slackFixture{key: key}, nil
}

// RoundTrip returns captured discovery and synthetic cryptographic responses without network access.
func (fixture *slackFixture) RoundTrip(request *http.Request) (*http.Response, error) {
	var body string
	switch request.Method + " " + request.URL.String() {
	case "GET https://slack.com/.well-known/openid-configuration":
		body = slackDiscovery
	case "GET https://slack.com/openid/connect/keys":
		encode := base64.RawURLEncoding.EncodeToString
		key := map[string]string{"kty": "RSA", "kid": "offline-key", "use": "sig", "alg": "RS256", "n": encode(fixture.key.N.Bytes()), "e": encode(big.NewInt(int64(fixture.key.E)).Bytes())}
		value, err := json.Marshal(map[string]any{"keys": []any{key}})
		if err != nil {
			return nil, err
		}
		body = string(value)
	case "POST https://slack.com/api/openid.connect.token":
		if err := request.ParseForm(); err != nil {
			return nil, err
		}
		if request.Form.Get("code") != "offline-code" || request.Form.Get("code_verifier") == "" || fixture.nonce == "" {
			return nil, fmt.Errorf("offline token request missing callback proof")
		}
		now := time.Now()
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": "https://slack.com", "aud": "example-slack-id", "sub": "U-example-alice",
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": fixture.nonce,
			"name": "Alice", "email": "alice@example.test", "email_verified": true,
		})
		token.Header["kid"] = "offline-key"
		signed, err := token.SignedString(fixture.key)
		if err != nil {
			return nil, err
		}
		value, err := json.Marshal(map[string]string{"access_token": "offline-access", "token_type": "Bearer", "id_token": signed})
		if err != nil {
			return nil, err
		}
		body = string(value)
	default:
		return nil, fmt.Errorf("unexpected request in offline Slack demonstration")
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
}

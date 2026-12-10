package oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TestAppleIdentityAuthenticity rejects identities without a valid issuer-bound signature and claims.
func TestAppleIdentityAuthenticity(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	clientKey := applePrivateKey(t)
	for _, mode := range []string{"valid", "string-verified", "unverified", "missing-verified", "legacy-nonce", "bad-signature", "wrong-issuer", "wrong-audience", "expired", "missing-expiry", "future-issued", "future-not-before", "wrong-nonce", "empty-subject", "unknown-key", "missing-key-id", "wrong-algorithm", "bad-jwks-type", "bad-jwks-algorithm", "bad-jwks-use", "invalid-modulus", "invalid-exponent", "empty-exponent", "long-exponent", "small-modulus", "even-exponent", "huge-exponent", "empty-token", "malformed-token", "jwks-error", "token-error", "invalid-key"} {
		t.Run(mode, func(t *testing.T) {
			claims := jwt.MapClaims{"iss": "https://appleid.apple.com", "aud": "client", "sub": "stable-apple-subject", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Add(-time.Minute).Unix(), "nonce": "nonce", "email": " ALICE@EXAMPLE.COM ", "email_verified": true}
			switch mode {
			case "string-verified":
				claims["email_verified"] = "true"
			case "unverified":
				claims["email_verified"] = false
			case "missing-verified":
				delete(claims, "email_verified")
			case "wrong-issuer":
				claims["iss"] = "https://attacker.example"
			case "wrong-audience":
				claims["aud"] = "other-client"
			case "expired":
				claims["exp"] = time.Now().Add(-time.Hour).Unix()
			case "missing-expiry":
				delete(claims, "exp")
			case "future-issued":
				claims["iat"] = time.Now().Add(time.Hour).Unix()
			case "future-not-before":
				claims["nbf"] = time.Now().Add(time.Hour).Unix()
			case "wrong-nonce":
				claims["nonce"] = "other-nonce"
			case "empty-subject":
				claims["sub"] = ""
			}
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			token.Header["kid"] = "provider-key"
			signingKey := any(key)
			if mode == "bad-signature" {
				other, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					t.Fatal(err)
				}
				signingKey = other
			}
			if mode == "missing-key-id" {
				delete(token.Header, "kid")
			}
			if mode == "wrong-algorithm" {
				token = jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
				token.Header["kid"] = "provider-key"
				signingKey = []byte("not-an-rsa-key")
			}
			encoded, err := token.SignedString(signingKey)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "empty-token" {
				encoded = ""
			}
			if mode == "malformed-token" {
				encoded = "not.a.jwt"
			}
			jwk := map[string]string{"kid": "provider-key", "kty": "RSA", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}
			switch mode {
			case "unknown-key":
				jwk["kid"] = "other"
			case "bad-jwks-type":
				jwk["kty"] = "EC"
			case "bad-jwks-algorithm":
				jwk["alg"] = "HS256"
			case "bad-jwks-use":
				jwk["use"] = "enc"
			case "invalid-modulus":
				jwk["n"] = "!"
			case "invalid-exponent":
				jwk["e"] = "!"
			case "empty-exponent":
				jwk["e"] = ""
			case "long-exponent":
				jwk["e"] = base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3, 4, 5})
			case "small-modulus":
				jwk["n"] = "AQ"
			case "even-exponent":
				jwk["e"] = "BA"
			case "huge-exponent":
				jwk["e"] = "_____w"
			}
			tokenCalls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/token":
					tokenCalls++
					if mode == "token-error" {
						w.WriteHeader(500)
						io.WriteString(w, "private-client-credential")
						return
					}
					if err := r.ParseForm(); err != nil {
						t.Error(err)
					}
					secret := r.PostForm.Get("client_secret")
					assertion, err := jwt.Parse(secret, func(*jwt.Token) (any, error) { return &clientKey.PublicKey, nil }, jwt.WithValidMethods([]string{"ES256"}), jwt.WithIssuer("team"), jwt.WithAudience("https://appleid.apple.com"), jwt.WithSubject("client"), jwt.WithExpirationRequired())
					if err != nil || !assertion.Valid || assertion.Header["kid"] != "client-key" {
						t.Error("invalid Apple client assertion")
					}
					if r.PostForm.Get("code") != "code" || r.PostForm.Get("code_verifier") != "verifier" || r.PostForm.Get("redirect_uri") != "https://app/callback" || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("client_id") != "client" {
						t.Error("Apple callback fields changed")
					}
					json.NewEncoder(w).Encode(map[string]string{"access_token": "apple-access", "refresh_token": "apple-refresh", "id_token": encoded})
				case "/keys":
					if r.Header.Get("Authorization") != "" {
						t.Error("credential sent to key endpoint")
					}
					if mode == "jwks-error" {
						w.WriteHeader(503)
						return
					}
					json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{jwk}})
				default:
					t.Error("unexpected Apple request")
				}
			}))
			defer server.Close()
			cfg := AppleConfig{ClientConfig: ClientConfig{ClientID: "client", TokenURL: server.URL + "/token"}, TeamID: "team", KeyID: "client-key", PrivateKey: clientKey, JWKSURL: server.URL + "/keys"}
			if mode == "invalid-key" {
				cfg.PrivateKey = &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P384()}}
			}
			p := NewApple(cfg)
			callback := Callback{Code: "code", RedirectURI: "https://app/callback", CodeVerifier: "verifier", Nonce: "nonce"}
			if mode == "legacy-nonce" {
				callback.Nonce = ""
			}
			got, err := p.ResolveIdentity(context.Background(), callback)
			valid := mode == "valid" || mode == "string-verified" || mode == "unverified" || mode == "missing-verified" || mode == "legacy-nonce"
			if valid {
				if err != nil {
					t.Fatal(err)
				}
				if got.Provider != "apple" || got.Subject != "stable-apple-subject" || got.Email != "alice@example.com" || got.EmailVerified != (mode != "unverified" && mode != "missing-verified") || got.AccessToken != "apple-access" || got.RefreshToken != "apple-refresh" {
					t.Fatal("Apple identity facts changed")
				}
			} else if err == nil || strings.Contains(err.Error(), "private-client-credential") {
				t.Fatalf("accepted invalid identity or exposed provider data: %v", err)
			}
			if mode == "invalid-key" && tokenCalls != 0 {
				t.Fatal("invalid client key sent a token request")
			}
		})
	}
}

// TestParseApplePrivateKey preserves encoded and literal deployment secret formats.
func TestParseApplePrivateKey(t *testing.T) {
	key := applePrivateKey(t)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, der := range [][]byte{pkcs8, ec} {
		raw := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		for _, value := range [][]byte{raw, []byte(base64.StdEncoding.EncodeToString(raw))} {
			parsed, err := ParseApplePrivateKey(value)
			if err != nil || parsed.D.Cmp(key.D) != 0 {
				t.Fatalf("parse private key: %v", err)
			}
		}
	}
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherDER, err := x509.MarshalPKCS8PrivateKey(other)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{nil, []byte("not PEM"), []byte(base64.StdEncoding.EncodeToString([]byte("not PEM"))), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("invalid DER")}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: otherDER}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDER})} {
		if _, err := ParseApplePrivateKey(raw); !errors.Is(err, ErrInvalidConfig) {
			t.Fatal("accepted invalid Apple private key")
		}
	}
}

// TestAppleVerificationRepresentations keeps non-boolean email claims conservative.
func TestAppleVerificationRepresentations(t *testing.T) {
	for _, tc := range []struct {
		raw      string
		verified bool
	}{{`{"email_verified":"TRUE"}`, true}, {`{"email_verified":true}`, true}, {`{"email_verified":"false"}`, false}, {`{"email_verified":7}`, false}, {`{}`, false}} {
		var claims appleClaims
		if err := json.Unmarshal([]byte(tc.raw), &claims); err != nil || claims.EmailVerified != tc.verified {
			t.Fatalf("claim %s: %v", tc.raw, err)
		}
	}
	var claims appleClaims
	if err := json.Unmarshal([]byte(`{"sub":7}`), &claims); err == nil {
		t.Fatal("accepted malformed registered claim")
	}
}

// applePrivateKey generates a local client assertion key without live credentials.
func applePrivateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// TestMalformedAppleSigningKeyFailsBeforeExchange rejects malformed typed key configuration.
func TestMalformedAppleSigningKeyFailsBeforeExchange(t *testing.T) {
	for _, key := range []*ecdsa.PrivateKey{{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()}}, {PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}, D: big.NewInt(0)}} {
		p := NewApple(AppleConfig{ClientConfig: ClientConfig{ClientID: "client", HTTPClient: &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
			t.Error("malformed key attempted a network request")
			return nil, errors.New("network disabled")
		})}}, TeamID: "team", KeyID: "key", PrivateKey: key})
		if _, err := p.ResolveIdentity(context.Background(), validCallback()); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("invalid typed signing key: %v", err)
		}
	}
}

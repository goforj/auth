package oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// AppleConfig supplies Sign in with Apple credentials and its trusted key endpoint.
// The private signing key must use P-256. ResponseMode defaults to form_post.
type AppleConfig struct {
	ClientConfig
	TeamID       string
	KeyID        string
	PrivateKey   *ecdsa.PrivateKey
	JWKSURL      string
	ResponseMode string
}

// NewApple exchanges authorization codes and verifies the returned Apple identity token.
func NewApple(cfg AppleConfig) *Client {
	cfg.TeamID = strings.TrimSpace(cfg.TeamID)
	cfg.KeyID = strings.TrimSpace(cfg.KeyID)
	p := newClient("apple", cfg.ClientConfig, "", "https://appleid.apple.com/auth/authorize", "https://appleid.apple.com/auth/token", []string{"name", "email"})
	p.apple = &cfg
	p.params["response_mode"] = first(cfg.ResponseMode, "form_post")
	p.resolve = func(ctx context.Context, token tokenResponse, callback Callback) (Identity, error) {
		claims, err := p.verifyApple(ctx, token.IDToken, callback.Nonce)
		if err != nil {
			return Identity{}, err
		}
		return Identity{Subject: claims.Subject, Email: claims.Email, EmailVerified: claims.EmailVerified}, nil
	}
	return p
}

// ParseApplePrivateKey accepts literal PEM or base64-encoded PEM in PKCS8 or EC format.
func ParseApplePrivateKey(raw []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			return nil, ErrInvalidConfig
		}
		block, _ = pem.Decode(decoded)
	}
	if block == nil {
		return nil, ErrInvalidConfig
	}
	var key *ecdsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		key, _ = parsed.(*ecdsa.PrivateKey)
	} else {
		key, _ = x509.ParseECPrivateKey(block.Bytes)
	}
	if key == nil || key.Curve != elliptic.P256() || key.D == nil || key.D.Sign() <= 0 || key.D.Cmp(key.Params().N) >= 0 {
		return nil, ErrInvalidConfig
	}
	return key, nil
}

// appleSecret signs the short-lived client assertion before the token request.
func (p *Client) appleSecret() (string, error) {
	cfg := p.apple
	if cfg.PrivateKey.Curve != elliptic.P256() || cfg.PrivateKey.D == nil || cfg.PrivateKey.X == nil || cfg.PrivateKey.Y == nil || cfg.PrivateKey.D.Sign() <= 0 || cfg.PrivateKey.D.Cmp(elliptic.P256().Params().N) >= 0 || !elliptic.P256().IsOnCurve(cfg.PrivateKey.X, cfg.PrivateKey.Y) {
		return "", ErrInvalidConfig
	}
	now := time.Now().UTC()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.RegisteredClaims{Issuer: cfg.TeamID, Subject: p.clientID, Audience: jwt.ClaimStrings{"https://appleid.apple.com"}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute))})
	token.Header["kid"] = cfg.KeyID
	return token.SignedString(cfg.PrivateKey)
}

// appleClaims permits Apple's boolean and string email_verified claim representations.
type appleClaims struct {
	jwt.RegisteredClaims
	Email         string `json:"email"`
	EmailVerified bool   `json:"-"`
	Nonce         string `json:"nonce"`
}

// UnmarshalJSON preserves the registered claim validation while accepting both verification encodings.
func (c *appleClaims) UnmarshalJSON(data []byte) error {
	type plain appleClaims
	aux := struct {
		*plain
		Verified json.RawMessage `json:"email_verified"`
	}{plain: (*plain)(c)}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	var verified bool
	if err := json.Unmarshal(aux.Verified, &verified); err == nil {
		c.EmailVerified = verified
		return nil
	}
	var value string
	if err := json.Unmarshal(aux.Verified, &value); err == nil {
		c.EmailVerified = strings.EqualFold(strings.TrimSpace(value), "true")
	}
	return nil
}

// verifyApple pins signing algorithm, issuer, audience and expiry to the configured Apple account.
func (p *Client) verifyApple(ctx context.Context, encoded, nonce string) (*appleClaims, error) {
	if strings.TrimSpace(encoded) == "" {
		return nil, ErrInvalidIdentity
	}
	var jwks struct {
		Keys []struct {
			ID        string `json:"kid"`
			Type      string `json:"kty"`
			Algorithm string `json:"alg"`
			Use       string `json:"use"`
			N         string `json:"n"`
			E         string `json:"e"`
		} `json:"keys"`
	}
	if err := p.request(ctx, "GET", first(p.apple.JWKSURL, "https://appleid.apple.com/auth/keys"), nil, "", &jwks); err != nil {
		return nil, err
	}
	claims := &appleClaims{}
	token, err := jwt.ParseWithClaims(encoded, claims, func(token *jwt.Token) (any, error) {
		id, _ := token.Header["kid"].(string)
		if id == "" {
			return nil, ErrInvalidIdentity
		}
		for _, key := range jwks.Keys {
			if key.ID != id || key.Type != "RSA" || (key.Algorithm != "" && key.Algorithm != "RS256") || (key.Use != "" && key.Use != "sig") {
				continue
			}
			modulus, err := base64.RawURLEncoding.DecodeString(key.N)
			if err != nil {
				return nil, ErrInvalidIdentity
			}
			exponent, err := base64.RawURLEncoding.DecodeString(key.E)
			if err != nil || len(exponent) == 0 || len(exponent) > 4 {
				return nil, ErrInvalidIdentity
			}
			e := uint64(0)
			for _, b := range exponent {
				e = e<<8 | uint64(b)
			}
			n := new(big.Int).SetBytes(modulus)
			if n.BitLen() < 2048 || e < 3 || e > 1<<31-1 || e%2 == 0 {
				return nil, ErrInvalidIdentity
			}
			return &rsa.PublicKey{N: n, E: int(e)}, nil
		}
		return nil, ErrInvalidIdentity
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer("https://appleid.apple.com"), jwt.WithAudience(p.clientID), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil || !token.Valid || claims.Subject == "" {
		return nil, ErrInvalidIdentity
	}
	if nonce != "" && subtle.ConstantTimeCompare([]byte(nonce), []byte(claims.Nonce)) != 1 {
		return nil, ErrInvalidIdentity
	}
	return claims, nil
}

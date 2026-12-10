package session_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/goforj/auth/session"
	"github.com/golang-jwt/jwt/v5"
)

// TestAccessCompatibility uses the original browser claim names independently of the new implementation.
func TestAccessCompatibility(t *testing.T) {
	key := []byte("test-only-signing-key")
	tokens, err := session.NewAccessTokens(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(time.Hour)
	want := session.Access{AccountID: 42, SessionID: "browser", Username: "casey", ExpiresAt: expires}
	legacy := jwt.MapClaims{"uid": 42, "sid": "browser", "usr": "casey", "sub": "42", "iat": now.Unix(), "exp": expires.Unix()}
	raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, legacy).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := tokens.Verify(raw)
	if err != nil || got != want {
		t.Fatalf("read existing credential: got %+v, error %v", got, err)
	}
	encoded, err := tokens.Sign(want)
	if err != nil {
		t.Fatal(err)
	}
	var decoded jwt.MapClaims
	_, err = jwt.ParseWithClaims(encoded, &decoded, func(*jwt.Token) (any, error) { return key, nil })
	if err != nil || decoded["uid"] != float64(42) || decoded["sub"] != "42" || decoded["sid"] != "browser" || decoded["usr"] != "casey" || decoded["exp"] != float64(expires.Unix()) || decoded["iat"] == nil {
		t.Fatal("new credential did not match the existing reader")
	}
}

// TestAccessValidation checks the signing and verification contracts at their public entry points.
func TestAccessValidation(t *testing.T) {
	if _, err := session.NewAccessTokens(nil); err == nil {
		t.Fatal("accepted empty key")
	}
	key := []byte("test-key")
	tokens, err := session.NewAccessTokens(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, access := range []session.Access{
		{SessionID: "abc", ExpiresAt: time.Now()}, {AccountID: 1, SessionID: "a.b", ExpiresAt: time.Now()}, {AccountID: 1, SessionID: "abc"},
	} {
		if _, err := tokens.Sign(access); !errors.Is(err, session.ErrInvalidAccess) {
			t.Fatal("accepted invalid access fields")
		}
	}
	if _, err := tokens.Verify("invalid"); !errors.Is(err, session.ErrInvalidAccess) {
		t.Fatal("accepted malformed token")
	}
	for _, tc := range []struct {
		name   string
		field  string
		value  any
		method jwt.SigningMethod
		key    []byte
	}{
		{"expiry missing", "exp", nil, jwt.SigningMethodHS256, key},
		{"expired", "exp", time.Now().Add(-time.Minute).Unix(), jwt.SigningMethodHS256, key},
		{"subject mismatch", "sub", "2", jwt.SigningMethodHS256, key},
		{"missing account", "uid", 0, jwt.SigningMethodHS256, key},
		{"invalid session", "sid", "", jwt.SigningMethodHS256, key},
		{"different algorithm", "usr", "casey", jwt.SigningMethodHS512, key},
		{"different key", "usr", "casey", jwt.SigningMethodHS256, []byte("other-test-key")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := jwt.MapClaims{"uid": 1, "sid": "browser", "sub": "1", "exp": time.Now().Add(time.Hour).Unix()}
			if tc.value == nil {
				delete(fields, tc.field)
			} else {
				fields[tc.field] = tc.value
			}
			raw, err := jwt.NewWithClaims(tc.method, fields).SignedString(tc.key)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tokens.Verify(raw); !errors.Is(err, session.ErrInvalidAccess) {
				t.Fatal("accepted invalid credential")
			}
		})
	}
}

// TestSigningKeyOwnership ensures a caller can discard or overwrite its input bytes after construction.
func TestSigningKeyOwnership(t *testing.T) {
	key := []byte("test-key-for-owned-buffer")
	tokens, err := session.NewAccessTokens(key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tokens.Sign(session.Access{AccountID: 1, SessionID: "browser", ExpiresAt: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	for i := range key {
		key[i] = 0
	}
	if _, err := tokens.Verify(raw); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%v %#v", tokens, tokens); got != "[redacted access signing key] [redacted access signing key]" {
		t.Fatal("signing key formatting was not redacted")
	}
}

// TestUninitializedSigner rejects the zero value on both credential operations.
func TestUninitializedSigner(t *testing.T) {
	var zero session.AccessTokens
	if _, err := zero.Sign(session.Access{AccountID: 1, SessionID: "browser", ExpiresAt: time.Now().Add(time.Hour)}); !errors.Is(err, session.ErrInvalidAccess) {
		t.Fatal(err)
	}
	if _, err := zero.Verify("credential"); !errors.Is(err, session.ErrInvalidAccess) {
		t.Fatal(err)
	}
}

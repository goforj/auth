package auth

import (
	"testing"
	"time"

	"github.com/goforj/auth/session"
)

// TestSessionLifetime checks boundary instants and malformed or pre-migration rows.
func TestSessionLifetime(t *testing.T) {
	now := time.Now()
	limit := now.Add(time.Hour)
	if !sessionDeadline(now, limit, 0).Equal(limit) || !sessionDeadline(now, limit, 2*time.Hour).Equal(limit) || !sessionDeadline(now, limit, time.Minute).Equal(now.Add(time.Minute)) {
		t.Fatal("incorrect session cap")
	}
	for _, tc := range []struct {
		name     string
		expires  time.Time
		absolute *time.Time
		idle     time.Duration
		want     bool
	}{
		{"old fixed", limit, nil, 0, true},
		{"expired", now, &limit, time.Minute, false},
		{"negative idle", limit, &limit, -1, false},
		{"missing cap", limit, nil, time.Minute, false},
		{"beyond cap", limit.Add(time.Nanosecond), &limit, time.Minute, false},
		{"last window", limit, &limit, time.Minute, true},
	} {
		a := ActiveSession{ExpiresAt: tc.expires, AbsoluteExpiresAt: tc.absolute, IdleTimeout: tc.idle}
		if a.validAt(now) != tc.want {
			t.Error(tc.name)
		}
	}
}

// TestIdleTimeoutCopies ensures configuration for one App cannot affect a sibling App.
func TestIdleTimeoutCopies(t *testing.T) {
	fixed := NewBrowser(nil, nil)
	sliding := fixed.WithIdleTimeout(time.Hour).WithPolicy(LoginPolicy{}, time.Minute)
	if fixed.service.idleTimeout != 0 || sliding.service.idleTimeout != time.Hour || sliding.WithIdleTimeout(-1).service.idleTimeout != 0 {
		t.Fatal("idle policy leaked across Apps")
	}
}

// TestNewLoginSession rejects invalid ownership or lifetime before generating bearer material.
func TestNewLoginSession(t *testing.T) {
	for _, tc := range []struct {
		id  int64
		ttl time.Duration
	}{{0, time.Hour}, {1, 0}} {
		if row, token, err := NewLoginSession(tc.id, tc.ttl, 0, session.Client{}); err != session.ErrInvalidRefresh || token.Encode() != "" || row.SessionID != "" {
			t.Fatalf("invalid session: %v", err)
		}
	}
}

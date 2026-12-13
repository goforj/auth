package ormsession

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/session"
)

// TestSessionDeadlines protects legacy fixed sessions and rejects invalid lifetime combinations.
func TestSessionDeadlines(t *testing.T) {
	now := time.Now().UTC()
	later := now.Add(time.Minute)
	end := later.Add(time.Minute)
	for _, test := range []struct {
		name    string
		expires time.Time
		limit   *time.Time
		idle    int64
		valid   bool
	}{
		{"legacy", later, nil, 0, true},
		{"expired", now, &end, 0, false},
		{"missing limit", later, nil, 1, false},
		{"invalid idle", later, &end, -1, false},
		{"beyond limit", end, &later, 1, false},
		{"at limit", later, &later, 1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := Record{ExpiresAt: test.expires, AbsoluteExpiresAt: test.limit, IdleTimeoutNS: test.idle}
			if r.validAt(now) != test.valid {
				t.Fatal("unexpected session eligibility")
			}
		})
	}
}

// TestInvalidWrites rejects incomplete requests before any database work.
func TestInvalidWrites(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	valid := auth.LoginSession{
		Principal: auth.Principal{AccountID: 1, SessionID: "session"},
		Digest:    "original", CreatedAt: now, ExpiresAt: now.Add(time.Minute), AbsoluteExpiresAt: now.Add(time.Hour),
	}
	var store Store
	for name, change := range map[string]func(*auth.LoginSession){
		"owner":             func(in *auth.LoginSession) { in.AccountID = 0 },
		"id":                func(in *auth.LoginSession) { in.SessionID = "" },
		"digest":            func(in *auth.LoginSession) { in.Digest = "" },
		"negative idle":     func(in *auth.LoginSession) { in.IdleTimeout = -1 },
		"expired":           func(in *auth.LoginSession) { in.ExpiresAt = in.CreatedAt },
		"absolute deadline": func(in *auth.LoginSession) { in.AbsoluteExpiresAt = now },
	} {
		t.Run(name, func(t *testing.T) {
			in := valid
			change(&in)
			if err := store.InsertSession(ctx, in); !errors.Is(err, auth.ErrBrowserUnauthorized) {
				t.Fatal(err)
			}
		})
	}
	for _, tc := range []struct {
		owner          int64
		sid, old, next string
	}{
		{0, "id", "old", "next"}, {1, "", "old", "next"}, {1, "id", "", "next"}, {1, "id", "old", ""}, {1, "id", "old", "old"},
	} {
		a := auth.ActiveSession{Principal: auth.Principal{AccountID: tc.owner, SessionID: tc.sid}, Digest: tc.old}
		if err := store.RotateDigest(ctx, a, tc.next, now, session.Client{}); !errors.Is(err, auth.ErrBrowserUnauthorized) {
			t.Fatal(err)
		}
	}
	for _, owner := range []int64{-1, 0} {
		if err := store.Revoke(ctx, owner, "id"); !errors.Is(err, auth.ErrBrowserUnauthorized) {
			t.Fatal(err)
		}
		if err := store.RevokeForAccount(ctx, owner, "", now); !errors.Is(err, auth.ErrBrowserUnauthorized) {
			t.Fatal(err)
		}
		if _, err := store.ActiveForAccount(ctx, owner, now); !errors.Is(err, auth.ErrBrowserUnauthorized) {
			t.Fatal(err)
		}
	}
	if err := store.Revoke(ctx, 1, ""); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatal(err)
	}
}

// TestRecordRedaction keeps all three stored digests out of JSON and diagnostics.
func TestRecordRedaction(t *testing.T) {
	row := Record{RefreshTokenHash: "secret-current", BrowserRefreshTokenHash: "secret-browser", PreviousRefreshTokenHash: "secret-prior"}
	data, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{string(data), fmt.Sprint(row), fmt.Sprintf("%#v", row), fmt.Sprintf("%+v", &row)} {
		if strings.Contains(out, "secret-") {
			t.Fatal("session digest leaked")
		}
	}
}

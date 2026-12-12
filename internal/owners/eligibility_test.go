package owners

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/goforj/auth"
)

// directory models the owner lookup without requiring credential operations.
type directory struct {
	auth.Accounts
	owner int64
	err   error
}

// SessionOwner rejects a read without a reservation during a write.
func (d directory) SessionOwner(_ context.Context, _ int64, lock bool) (auth.SessionOwner, error) {
	if !lock {
		panic("unlocked eligibility read")
	}
	return auth.SessionOwner{ID: d.owner}, d.err
}

// TestEligible checks that secondary rules can only narrow the locked account's eligibility.
func TestEligible(t *testing.T) {
	failure := errors.New("directory outage")
	for _, tc := range []struct {
		name            string
		directory       auth.Accounts
		active, allowed bool
		err             error
	}{
		{"stock", nil, true, true, nil},
		{"inactive", directory{err: failure}, false, false, nil},
		{"eligible", directory{owner: 1}, true, true, nil},
		{"different account", directory{owner: 2}, true, false, nil},
		{"suspended", directory{err: auth.ErrAccountNotFound}, true, false, nil},
		{"outage", directory{err: failure}, true, false, failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ok, err := Eligible(t.Context(), tc.directory, 1, tc.active)
			if ok != tc.allowed || !errors.Is(err, tc.err) {
				t.Fatalf("eligible=%v error=%v", ok, err)
			}
		})
	}
}

// TestCheckRotation covers the original deadline as well as the proposed successor.
func TestCheckRotation(t *testing.T) {
	now := time.Now()
	later := now.Add(time.Minute)
	end := now.Add(time.Hour)
	for _, tc := range []struct {
		name         string
		expiry, next time.Time
		limit        *time.Time
		idle         time.Duration
		valid        bool
	}{
		{"legacy", later, later, nil, 0, true},
		{"fixed extension", later, end, &end, 0, false},
		{"late write", now, later, &end, time.Minute, false},
		{"expired successor", later, now, &end, time.Minute, false},
		{"invalid original", end, later, &later, time.Minute, false},
		{"missing limit", later, later, nil, time.Minute, false},
		{"hard limit", later, end, &later, time.Hour, false},
		{"idle limit", later, end, &end, time.Minute, false},
		{"sliding", later, end, &end, time.Hour, true},
	} {
		a := auth.ActiveSession{ExpiresAt: tc.expiry, AbsoluteExpiresAt: tc.limit, IdleTimeout: tc.idle}
		err := CheckRotation(a, tc.next, now)
		if tc.valid && err != nil || !tc.valid && !errors.Is(err, auth.ErrBrowserUnauthorized) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

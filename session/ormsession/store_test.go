package ormsession

import (
	"testing"
	"time"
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

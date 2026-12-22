package records

import "time"

// SessionActivity selects only the state needed for an ordinary access request.
// Renewal and mutation still load the full session under the existing locks.
//
//orm:columns
type SessionActivity struct {
	ID                string
	UserID            int64
	ExpiresAt         time.Time
	RevokedAt         *time.Time
	CreatedAt         time.Time
	LastSeenAt        *time.Time
	AbsoluteExpiresAt *time.Time
	IdleTimeoutNS     int64 //orm:column idle_timeout_ns
}

// TableName keeps the activity projection on the session store's table.
func (SessionActivity) TableName() string { return "auth_sessions" }

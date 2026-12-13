package ormsession

import "time"

// Record maps one row of auth_sessions.
type Record struct {
	ID                        string
	UserID                    int64
	RefreshTokenHash          string `json:"-"`
	RefreshRotatedAt          *time.Time
	ExpiresAt                 time.Time
	RevokedAt                 *time.Time
	LastSeenAt                *time.Time
	UserAgent                 string
	IPAddress                 string //orm:column ip_address
	CreatedAt                 time.Time
	UpdatedAt                 time.Time
	BrowserRefreshExpiresAt   *time.Time
	BrowserRefreshTokenHash   string `json:"-"`
	PreviousRefreshTokenHash  string `json:"-"`
	PreviousRefreshValidUntil *time.Time
	PreviousRefreshUserAgent  string
	PreviousRefreshIPAddress  string //orm:column previous_refresh_ip_address
	AbsoluteExpiresAt         *time.Time
	IdleTimeoutNS             int64
}

// TableName identifies the database table for generation.
func (Record) TableName() string { return "auth_sessions" }

// String keeps session digests and browser metadata out of diagnostic messages.
func (Record) String() string { return "[redacted session]" }

// GoString preserves redaction in Go-syntax diagnostics.
func (r Record) GoString() string { return r.String() }

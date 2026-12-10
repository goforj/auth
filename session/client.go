package session

// Client identifies a browser for session activity and concurrent refresh recovery.
// The App resolves IPAddress using its trusted proxy configuration.
type Client struct {
	UserAgent string
	IPAddress string
}

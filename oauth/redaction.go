package oauth

// String keeps Client values and pointers opaque in ordinary diagnostic formatting.
func (Client) String() string { return "oauth.Client{redacted}" }

// GoString keeps Client values and pointers opaque in Go-syntax diagnostic formatting.
func (Client) GoString() string { return "oauth.Client{redacted}" }

// String avoids exposing callback state, PKCE or nonce through diagnostic formatting.
func (State) String() string { return "oauth.State{redacted}" }

// GoString avoids exposing callback state, PKCE or nonce through Go-syntax formatting.
func (State) GoString() string { return "oauth.State{redacted}" }

// MarshalJSON keeps state diagnostic serialization opaque; fields remain available for explicit authorization encoding.
func (State) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// String avoids exposing callback credentials through diagnostic formatting.
func (Callback) String() string { return "oauth.Callback{redacted}" }

// GoString avoids exposing callback credentials through Go-syntax formatting.
func (Callback) GoString() string { return "oauth.Callback{redacted}" }

// MarshalJSON keeps callback diagnostics opaque without changing explicit provider exchanges.
func (Callback) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// String avoids exposing provider credentials or raw profiles through diagnostic formatting.
func (Identity) String() string { return "oauth.Identity{redacted}" }

// GoString avoids exposing provider credentials or raw profiles through Go-syntax formatting.
func (Identity) GoString() string { return "oauth.Identity{redacted}" }

// String prevents an injected HTTP transport from exposing credentials in diagnostic formatting.
func (ClientConfig) String() string { return "oauth.ClientConfig{redacted}" }

// GoString prevents an injected HTTP transport from exposing credentials in Go-syntax formatting.
func (ClientConfig) GoString() string { return "oauth.ClientConfig{redacted}" }

// MarshalJSON avoids serializing credential-bearing transport and endpoint configuration.
func (ClientConfig) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// String keeps GitHub client credentials out of ordinary diagnostic output.
func (GitHubConfig) String() string { return "oauth.GitHubConfig{redacted}" }

// GoString keeps GitHub client credentials out of Go-syntax diagnostic output.
func (GitHubConfig) GoString() string { return "oauth.GitHubConfig{redacted}" }

// MarshalJSON keeps GitHub client credentials out of diagnostic serialization.
func (GitHubConfig) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// String keeps Google client credentials out of ordinary diagnostic output.
func (GoogleConfig) String() string { return "oauth.GoogleConfig{redacted}" }

// GoString keeps Google client credentials out of Go-syntax diagnostic output.
func (GoogleConfig) GoString() string { return "oauth.GoogleConfig{redacted}" }

// MarshalJSON keeps Google client credentials out of diagnostic serialization.
func (GoogleConfig) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// String keeps Microsoft client credentials out of ordinary diagnostic output.
func (MicrosoftConfig) String() string { return "oauth.MicrosoftConfig{redacted}" }

// GoString keeps Microsoft client credentials out of Go-syntax diagnostic output.
func (MicrosoftConfig) GoString() string { return "oauth.MicrosoftConfig{redacted}" }

// MarshalJSON keeps Microsoft client credentials out of diagnostic serialization.
func (MicrosoftConfig) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// String keeps Apple signing keys out of ordinary diagnostic output.
func (AppleConfig) String() string { return "oauth.AppleConfig{redacted}" }

// GoString keeps Apple signing keys out of Go-syntax diagnostic output.
func (AppleConfig) GoString() string { return "oauth.AppleConfig{redacted}" }

// MarshalJSON keeps Apple signing keys out of diagnostic serialization.
func (AppleConfig) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// String keeps custom provider credentials out of ordinary diagnostic output.
func (CustomConfig) String() string { return "oauth.CustomConfig{redacted}" }

// GoString keeps custom provider credentials out of Go-syntax diagnostic output.
func (CustomConfig) GoString() string { return "oauth.CustomConfig{redacted}" }

// MarshalJSON keeps custom provider credentials out of diagnostic serialization.
func (CustomConfig) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

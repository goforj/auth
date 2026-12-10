package authgorm

// String keeps browser-binding outputs and authorization state out of diagnostic formatting.
func (OAuthStart) String() string { return "authgorm.OAuthStart{redacted}" }

// GoString keeps browser-binding outputs and authorization state out of Go-syntax formatting.
func (OAuthStart) GoString() string { return "authgorm.OAuthStart{redacted}" }

// MarshalJSON avoids accidental serialization; adapters explicitly set cookies and redirect using the fields.
func (OAuthStart) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// String keeps callback state, code and browser binding out of diagnostic formatting.
func (OAuthCompleteInput) String() string { return "authgorm.OAuthCompleteInput{redacted}" }

// GoString keeps callback state, code and browser binding out of Go-syntax formatting.
func (OAuthCompleteInput) GoString() string { return "authgorm.OAuthCompleteInput{redacted}" }

// MarshalJSON avoids accidental serialization of callback credentials and original session binding.
func (OAuthCompleteInput) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// String keeps committed session credentials out of diagnostic formatting.
func (OAuthResult) String() string { return "authgorm.OAuthResult{redacted}" }

// GoString keeps committed session credentials out of Go-syntax formatting.
func (OAuthResult) GoString() string { return "authgorm.OAuthResult{redacted}" }

// MarshalJSON avoids exposing a session result through incidental diagnostic serialization.
func (OAuthResult) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// String keeps the original link-session binding out of diagnostic formatting.
func (OAuthStartInput) String() string { return "authgorm.OAuthStartInput{redacted}" }

// GoString keeps the original link-session binding out of Go-syntax formatting.
func (OAuthStartInput) GoString() string { return "authgorm.OAuthStartInput{redacted}" }

// MarshalJSON avoids serializing the authenticated link principal through incidental diagnostics.
func (OAuthStartInput) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

package oauthflow

// String keeps browser-binding outputs and authorization state out of diagnostic formatting.
func (Start) String() string { return "oauthflow.Start{redacted}" }

// GoString keeps browser-binding outputs and authorization state out of Go-syntax formatting.
func (Start) GoString() string { return "oauthflow.Start{redacted}" }

// MarshalJSON avoids accidental serialization; adapters explicitly set cookies and redirect using the fields.
func (Start) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// String keeps callback state, code and browser binding out of diagnostic formatting.
func (CompleteInput) String() string { return "oauthflow.CompleteInput{redacted}" }

// GoString keeps callback state, code and browser binding out of Go-syntax formatting.
func (CompleteInput) GoString() string { return "oauthflow.CompleteInput{redacted}" }

// MarshalJSON avoids accidental serialization of callback credentials and original session binding.
func (CompleteInput) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// String keeps committed session credentials out of diagnostic formatting.
func (Result) String() string { return "oauthflow.Result{redacted}" }

// GoString keeps committed session credentials out of Go-syntax formatting.
func (Result) GoString() string { return "oauthflow.Result{redacted}" }

// MarshalJSON avoids exposing a session result through incidental diagnostic serialization.
func (Result) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// String keeps the original link-session binding out of diagnostic formatting.
func (StartInput) String() string { return "oauthflow.StartInput{redacted}" }

// GoString keeps the original link-session binding out of Go-syntax formatting.
func (StartInput) GoString() string { return "oauthflow.StartInput{redacted}" }

// MarshalJSON avoids serializing the authenticated link principal through incidental diagnostics.
func (StartInput) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

// String keeps PKCE and state material out of diagnostics.
func (StateRecord) String() string { return "oauthflow.StateRecord{redacted}" }

// GoString keeps PKCE and state material out of Go-syntax diagnostics.
func (r StateRecord) GoString() string { return r.String() }

// MarshalJSON prevents incidental serialization of a callback reservation.
func (StateRecord) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }

// String protects the browser digest and link principal.
func (Claim) String() string { return "oauthflow.Claim{redacted}" }

// GoString protects the browser digest and link principal in Go-syntax diagnostics.
func (c Claim) GoString() string { return c.String() }

// MarshalJSON prevents accidental serialization of private callback bindings.
func (Claim) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }

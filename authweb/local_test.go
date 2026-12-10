package authweb_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authweb"
)

// publicProfile demonstrates an App-owned presentation with no account model interface.
type publicProfile struct {
	Name string `json:"name"`
}

// TestLocalInputs rejects malformed or incomplete payloads before any account or cookie operation.
func TestLocalInputs(t *testing.T) {
	login := func(r authweb.Exchange) error {
		return authweb.Login[publicProfile](r, auth.GrantClient{}, nil, nil, nil)
	}
	signup := func(r authweb.Exchange) error {
		return authweb.Register[publicProfile](r, auth.GrantClient{}, nil, nil)
	}
	for _, test := range []struct {
		endpoint             func(authweb.Exchange) error
		media, body, message string
	}{
		{login, "text/plain", "{}", "invalid payload"},
		{login, "application/json", "!", "invalid payload"},
		{login, "application/json", `{"login":"  ","password":"x"}`, "login and password are required"},
		{login, "application/json", `{"login":"alice"}`, "login and password are required"},
		{signup, "text/plain", "{}", "invalid payload"},
		{signup, "application/json", "!", "invalid payload"},
		{signup, "application/json", `{"display_name":"  ","email":"a@example.test","password":"x"}`, "display_name, email, and password are required"},
		{signup, "application/json", `{"display_name":"Alice","email":"  ","password":"x"}`, "display_name, email, and password are required"},
		{signup, "application/json", `{"display_name":"Alice","email":"a@example.test"}`, "display_name, email, and password are required"},
	} {
		request(t, test.media, test.body, 400, denial(test.message), test.endpoint)
	}
}

// TestLocalLoginOutcomes maps typed denials and preserves cookies unless the credentials are invalid.
func TestLocalLoginOutcomes(t *testing.T) {
	client := auth.GrantClient{UserAgent: "trusted browser", IPAddress: "127.0.0.1"}
	tokens := authweb.SessionTokens{AccessToken: "issued-access", RefreshToken: "issued-refresh", AccessExpiresAt: time.Now().Add(time.Minute), RefreshExpiresAt: time.Now().Add(time.Hour)}
	for _, test := range []struct {
		name         string
		err          error
		status       int
		message      string
		write, clear int
	}{
		{name: "success", status: 200, write: 1},
		{name: "invalid", err: fmt.Errorf("private lookup: %w", auth.ErrInvalidCredentials), status: 401, message: "invalid credentials", clear: 1},
		{name: "throttled", err: fmt.Errorf("private throttle: %w", auth.ErrRateLimited), status: 429, message: "rate limited"},
		{name: "locked", err: fmt.Errorf("private lockout: %w", auth.ErrAccountLocked), status: 423, message: "account locked"},
		{name: "storage", err: errors.New("private database relation and credential details"), status: 500, message: "authentication unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			writes, clears := 0, 0
			want := denial(test.message)
			if test.err == nil {
				want = map[string]any{"ok": true, "user": map[string]any{"name": "Public Alice"}}
			}
			request(t, "application/json", `{"login":" Alice ","password":" raw password ","remember":true,"ip_address":"forged","user_agent":"forged"}`, test.status, want, func(r authweb.Exchange) error {
				return authweb.Login(r, client, func(ctx context.Context, input auth.LoginInput) (publicProfile, authweb.SessionTokens, error) {
					if ctx != r.Context() || input.Login != "Alice" || input.Password != " raw password " || !input.Remember || input.UserAgent != client.UserAgent || input.IPAddress != client.IPAddress {
						t.Fatal("lost typed request or trusted metadata")
					}
					return publicProfile{Name: "Public Alice"}, tokens, test.err
				}, func(got authweb.SessionTokens) {
					writes++
					if got != tokens {
						t.Fatal("changed committed credentials")
					}
				}, func() { clears++ })
			})
			if writes != test.write || clears != test.clear {
				t.Fatalf("cookie writes=%d clears=%d", writes, clears)
			}
		})
	}
}

// TestRegistrationOutcomes maps account denials without exposing operational context or unrelated error text.
func TestRegistrationOutcomes(t *testing.T) {
	weak := auth.PasswordPolicy{MinLength: 8}.Validate("short")
	for _, test := range []struct {
		name    string
		err     error
		status  int
		message string
	}{
		{"disabled", fmt.Errorf("private policy: %w", auth.ErrSignupDisabled), 403, "signup disabled"},
		{"username", fmt.Errorf("private index: %w", auth.ErrUsernameTaken), 409, "username already in use"},
		{"email", fmt.Errorf("private index: %w", auth.ErrEmailTaken), 409, "email already in use"},
		{"invalid", auth.ErrInvalidCredentials, 400, "display_name, email, and password are required"},
		{"throttled", auth.ErrRateLimited, 429, "rate limited"},
		{"locked", auth.ErrAccountLocked, 423, "account locked"},
		{"policy", fmt.Errorf("private account: %w", weak), 400, "password must be at least 8 characters"},
		{"policy sentinel", fmt.Errorf("private account: %w", auth.ErrWeakPassword), 400, "weak password"},
		{"storage", errors.New("private database connection and credential details"), 500, "account creation unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			writes := 0
			request(t, "application/json", `{"display_name":"Alice","email":"a@example.test","password":"Secret-1!"}`, test.status, denial(test.message), func(r authweb.Exchange) error {
				return authweb.Register(r, auth.GrantClient{}, func(context.Context, authweb.RegistrationInput) (authweb.Registration[publicProfile], error) {
					return authweb.Registration[publicProfile]{User: publicProfile{Name: "Hidden"}, Tokens: &authweb.SessionTokens{AccessToken: "must-not-escape"}}, test.err
				}, func(authweb.SessionTokens) { writes++ })
			})
			if writes != 0 {
				t.Fatal("failed registration changed browser credentials")
			}
		})
	}
}

// TestRegistrationPresentation preserves the public envelope and requires verification before writing any session cookie.
func TestRegistrationPresentation(t *testing.T) {
	token, err := auth.NewVerificationToken()
	if err != nil {
		t.Fatal(err)
	}
	tokens := authweb.SessionTokens{AccessToken: "issued-access", RefreshToken: "issued-refresh", AccessExpiresAt: time.Now().Add(time.Minute), RefreshExpiresAt: time.Now().Add(time.Hour)}
	client := auth.GrantClient{UserAgent: "trusted browser", IPAddress: "127.0.0.1"}
	for _, test := range []struct {
		name                          string
		verification, expose, session bool
		writes                        int
	}{
		{name: "session", session: true, writes: 1},
		{name: "no automatic session"},
		{name: "verification", verification: true},
		{name: "development verification", verification: true, expose: true},
		{name: "verification suppresses session", verification: true, session: true},
		{name: "unrequested development grant", session: true, expose: true, writes: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			writes := 0
			want := map[string]any{"ok": true, "user": map[string]any{"name": "Public Alice"}}
			if test.verification {
				want["requires_email_verification"] = true
				if test.expose {
					want["verification_token"] = token.Encode()
				}
			}
			request(t, "application/json", `{"username":" Alice ","display_name":" Public Alice ","email":" a@example.test ","password":" raw password ","remember":true,"active":false,"organization_id":999,"ip_address":"forged"}`, 200, want, func(r authweb.Exchange) error {
				return authweb.Register(r, client, func(ctx context.Context, input authweb.RegistrationInput) (authweb.Registration[publicProfile], error) {
					fields := input.Credentials
					if ctx != r.Context() || fields.Username != "Alice" || fields.DisplayName != "Public Alice" || fields.Email != "a@example.test" || fields.Password != " raw password " || !fields.Active || !input.Remember || input.Client != client {
						t.Fatal("changed signup fields or accepted untrusted admission/client metadata")
					}
					outcome := authweb.Registration[publicProfile]{User: publicProfile{Name: "Public Alice"}, RequiresEmailVerification: test.verification}
					if test.session {
						outcome.Tokens = &tokens
					}
					if test.expose {
						outcome.VerificationToken = token
					}
					return outcome, nil
				}, func(got authweb.SessionTokens) {
					writes++
					if got != tokens {
						t.Fatal("changed committed credentials")
					}
				})
			})
			if writes != test.writes {
				t.Fatalf("cookie writes=%d, want%d", writes, test.writes)
			}
		})
	}
}

// TestLocalMetadataRedaction keeps the nested credential and issued grants out of ordinary diagnostics.
func TestLocalMetadataRedaction(t *testing.T) {
	input := authweb.RegistrationInput{Credentials: auth.LocalCredentials{Password: "private-password"}}
	token, err := auth.NewVerificationToken()
	if err != nil {
		t.Fatal(err)
	}
	outcome := authweb.Registration[publicProfile]{Tokens: &authweb.SessionTokens{AccessToken: "private-access", RefreshToken: "private-refresh"}, VerificationToken: token}
	for _, value := range []any{input, outcome} {
		rendered := fmt.Sprintf("%+v %#v", value, value)
		for _, secret := range []string{"private-password", "private-access", "private-refresh", token.Encode()} {
			if strings.Contains(rendered, secret) {
				t.Fatal("credential escaped diagnostic formatting")
			}
		}
	}
}

// TestLocalResponseFailure preserves JSON adapter errors after the endpoint performs the correct cookie action.
func TestLocalResponseFailure(t *testing.T) {
	target := errors.New("response connection unavailable")
	bound := localBoundExchange{failure: target}
	if err := authweb.Login(bound, auth.GrantClient{}, func(context.Context, auth.LoginInput) (publicProfile, authweb.SessionTokens, error) {
		return publicProfile{}, authweb.SessionTokens{}, nil
	}, func(authweb.SessionTokens) {}, func() {}); !errors.Is(err, target) {
		t.Fatal(err)
	}
	if err := authweb.Register(bound, auth.GrantClient{}, func(context.Context, authweb.RegistrationInput) (authweb.Registration[publicProfile], error) {
		return authweb.Registration[publicProfile]{}, nil
	}, func(authweb.SessionTokens) {}); !errors.Is(err, target) {
		t.Fatal(err)
	}
}

// localBoundExchange lets response-error tests use the same ordinary public request binding boundary.
type localBoundExchange struct{ failure error }

// Context retains the request's required Go context.
func (localBoundExchange) Context() context.Context { return context.Background() }

// Bind populates validated payloads through their actual JSON tags.
func (localBoundExchange) Bind(target any) error {
	return json.Unmarshal([]byte(`{"login":"alice","username":"alice","display_name":"Alice","email":"a@example.test","password":"Secret-1!"}`), target)
}

// JSON reproduces a response writer failure after the account and cookie operations.
func (r localBoundExchange) JSON(int, any) error { return r.failure }

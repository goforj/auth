package authapp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"goforj.dev/web"
	"goforj.dev/web/webtest"
)

// recordedMetrics captures the labels an application receives.
type recordedMetrics struct {
	enabled bool
	calls   int
	labels  [4]string
}

// AuthEnabled lets the test exercise runtime changes to metric collection.
func (m *recordedMetrics) AuthEnabled() bool { return m.enabled }

// RecordAuthFlow preserves the last observation for comparison.
func (m *recordedMetrics) RecordAuthFlow(flow, status, reason, provider string, _ time.Duration) {
	m.calls++
	m.labels = [4]string{flow, status, reason, provider}
}

// TestMetrics checks that operational errors never become free-form labels.
func TestMetrics(t *testing.T) {
	m := &recordedMetrics{}
	s := &Service{options: Options{Metrics: m}}
	var err error
	s.observe("login", "na", &err)()
	if m.calls != 0 {
		t.Fatal("disabled metrics received a call")
	}
	m.enabled = true
	for n, c := range []struct {
		err            error
		status, reason string
	}{
		{nil, "succeeded", "na"},
		{ErrRateLimited, "rate_limited", "rate_limited"},
		{ErrAccountLocked, "locked", "account_locked"},
		{ErrInvalidCredentials, "invalid", "invalid_credentials"},
		{ErrUnauthorized, "unauthorized", "invalid_session"},
		{ErrProviderDisabled, "not_found", "provider_unavailable"},
		{ErrInvalidOAuthState, "unauthorized", "invalid_state"},
		{ErrIdentityLinkRequired, "conflict", "identity_link_required"},
		{ErrWeakPassword, "invalid", "weak_password"},
		{ErrInvalidPasswordResetToken, "invalid", "invalid_token"},
		{ErrInvalidEmailVerificationToken, "invalid", "invalid_token"},
		{errors.New("database unavailable"), "failed", "internal_error"},
	} {
		finish := s.observe("login", "na", &err)
		err = c.err
		finish()
		if m.calls != n+1 || m.labels != [4]string{"login", c.status, c.reason, "na"} {
			t.Fatalf("case %d: %v", n, m.labels)
		}
	}
}

// TestProjectProfile checks that a Project can replace the public account page.
func TestProjectProfile(t *testing.T) {
	s := &Service{options: Options{Profile: func(r web.Context, u TokenUser) error {
		return r.Text(http.StatusOK, u.Username)
	}}}
	rec := httptest.NewRecorder()
	r := webtest.NewContext(httptest.NewRequest("GET", "/me", nil), rec, "/me", nil)
	r.Set(string(currentUserKey), &User{ID: 3, Username: "river"})
	if err := NewController(s).Me(r); err != nil || rec.Body.String() != "river" {
		t.Fatalf("profile: %v", err)
	}
}

// TestProviderRegistry checks that adding a provider to one App leaves another unchanged.
func TestProviderRegistry(t *testing.T) {
	empty := &OAuthProviders{}
	first := empty.With(NewGoogleProvider())
	second := first.With(NewAppleProvider())
	if len(empty.Names()) != 0 || len(first.Names()) != 1 || len(second.Names()) != 2 || second.Names()[0] != "apple" {
		t.Fatal("registry was mutated or unsorted")
	}
}

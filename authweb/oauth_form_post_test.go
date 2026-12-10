package authweb_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/goforj/auth/authweb"
)

// TestOAuthFormPostContinuationEscapesAndContainsCredentials enforces the response's disclosure and embedding boundary.
func TestOAuthFormPostContinuationEscapesAndContainsCredentials(t *testing.T) {
	code := `private-code"><script>window.leak=1</script>&'`
	state := `private-state"><img src="https://other.example/">`
	request := httptest.NewRequest(http.MethodPost, "https://app.example/callback", strings.NewReader(url.Values{"code": {code}, "state": {state}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	continued, err := authweb.ContinueOAuthFormPost(recorder, request, "/api/v1/auth/oauth/apple/callback", state, code)
	if err != nil || !continued || recorder.Code != http.StatusOK {
		t.Fatalf("continuation response: %v", err)
	}
	body := recorder.Body.String()
	if strings.Contains(body, code) || strings.Contains(body, state) || strings.Contains(body, `<img`) || strings.Contains(body, `window.leak=1</script>`) || !strings.Contains(body, `action="/api/v1/auth/oauth/apple/callback"`) {
		t.Fatal("provider input escaped its hidden form fields")
	}
	for key, value := range map[string]string{"Cache-Control": "no-store", "Pragma": "no-cache", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"} {
		if recorder.Header().Get(key) != value {
			t.Fatalf("missing continuation policy %s", key)
		}
	}
	policy := recorder.Header().Get("Content-Security-Policy")
	for _, directive := range []string{"default-src 'none'", "form-action 'self'", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(policy, directive) {
			t.Fatalf("missing %s", directive)
		}
	}
	nonce := regexp.MustCompile(`script-src 'nonce-([A-Za-z0-9_-]+)'`).FindStringSubmatch(policy)
	if len(nonce) != 2 || len(nonce[1]) < 40 || !strings.Contains(body, `nonce="`+nonce[1]+`"`) {
		t.Fatal("auto-submit script lacks its generated CSP nonce")
	}
	if strings.Contains(policy, code) || strings.Contains(policy, state) || recorder.Header().Get("Location") != "" || len(recorder.Result().Cookies()) != 0 {
		t.Fatal("continuation leaked credentials outside the body or changed cookie policy")
	}
}

// TestOAuthFormPostContinuationDoesNotAuthenticateMarkers leaves all callback proof to the lifecycle operation.
func TestOAuthFormPostContinuationDoesNotAuthenticateMarkers(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		body := url.Values{"auth_oauth_same_site_resume": {"1"}}.Encode()
		request := httptest.NewRequest(method, "https://app.example/callback?state=ignored", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		recorder := httptest.NewRecorder()
		continued, err := authweb.ContinueOAuthFormPost(recorder, request, "/callback", "state", "code")
		if err != nil || continued || recorder.Body.Len() != 0 || len(recorder.Header()) != 0 {
			t.Fatalf("normal callback was intercepted: %v", err)
		}
	}
}

// TestOAuthFormPostRejectsNonlocalAndMalformedInput prevents continuation actions from becoming open redirects.
func TestOAuthFormPostRejectsNonlocalAndMalformedInput(t *testing.T) {
	for _, action := range []string{"https://other.example/callback", "//other.example/callback", "/\\other.example", "/callback?code=private", "/callback#private", "/callback\r\nheader", "%"} {
		request := httptest.NewRequest(http.MethodPost, "https://app.example/callback", nil)
		recorder := httptest.NewRecorder()
		if continued, err := authweb.ContinueOAuthFormPost(recorder, request, action, "state", "code"); continued || !errors.Is(err, authweb.ErrInvalidOAuthFormPost) || recorder.Body.Len() != 0 {
			t.Fatalf("accepted nonlocal action %q", action)
		}
	}
	for _, values := range [][2]string{{"", "code"}, {"state", ""}, {strings.Repeat("s", 1025), "code"}, {"state", strings.Repeat("c", 32769)}} {
		recorder := httptest.NewRecorder()
		if _, err := authweb.ContinueOAuthFormPost(recorder, httptest.NewRequest(http.MethodPost, "/callback", nil), "/callback", values[0], values[1]); !errors.Is(err, authweb.ErrInvalidOAuthFormPost) {
			t.Fatal("accepted missing or oversized continuation input")
		}
	}
	malformed := httptest.NewRequest(http.MethodPost, "/callback", strings.NewReader("code=%invalid"))
	malformed.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := authweb.ContinueOAuthFormPost(httptest.NewRecorder(), malformed, "/callback", "state", "code"); !errors.Is(err, authweb.ErrInvalidOAuthFormPost) {
		t.Fatal("malformed form accepted")
	}
}

// TestOAuthFormPostWriteFailureIsOpaque prevents a writer error from disclosing response contents to framework logs.
func TestOAuthFormPostWriteFailureIsOpaque(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/callback", nil)
	if continued, err := authweb.ContinueOAuthFormPost(failedOAuthWriter{httptest.NewRecorder()}, request, "/callback", "private-state", "private-code"); !continued || !errors.Is(err, authweb.ErrOAuthFormPostUnavailable) || strings.Contains(fmt.Sprint(err), "private-code") {
		t.Fatal("response failure leaked provider data")
	}
}

// failedOAuthWriter provides a deterministic failure after headers without logging the hidden form payload.
type failedOAuthWriter struct{ http.ResponseWriter }

// Write simulates an output failure carrying sensitive implementation detail.
func (failedOAuthWriter) Write([]byte) (int, error) {
	return 0, fmt.Errorf("%w: private-code", io.ErrClosedPipe)
}

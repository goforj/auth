package authweb

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// ErrInvalidOAuthFormPost indicates invalid continuation input or a nonlocal callback action.
var ErrInvalidOAuthFormPost = errors.New("authweb: invalid oauth form post")

// ErrOAuthFormPostUnavailable keeps response and entropy failures opaque to request diagnostics.
var ErrOAuthFormPostUnavailable = errors.New("authweb: oauth form continuation unavailable")

// oauthFormPostResumeField selects the first-party continuation without granting any authorization.
const oauthFormPostResumeField = "auth_oauth_same_site_resume"

// oauthFormPostTemplate confines provider credentials to escaped hidden POST fields on a first-party document.
var oauthFormPostTemplate = template.Must(template.New("oauth-form-post").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><title>Complete sign-in</title></head>
<body><form id="oauth-resume" method="post" action="{{.Action}}" autocomplete="off">
<input type="hidden" name="code" value="{{.Code}}">
<input type="hidden" name="state" value="{{.State}}">
<input type="hidden" name="auth_oauth_same_site_resume" value="1">
<button type="submit">Continue signing in</button>
</form><script nonce="{{.Nonce}}">document.getElementById("oauth-resume").submit();</script></body></html>`))

// ContinueOAuthFormPost turns a cross-site provider POST into a same-site POST before authentication.
// The caller supplies its registered canonical local callback path, never a request Host, query or return URL.
// The first-party document lets the browser send existing SameSite=Lax authentication cookies on continuation.
// A true return means the response was written. A false return means normal callback verification must proceed.
// The resume field is only a rendering marker: callers must still verify single-use state, browser proof,
// provider identity and the original account/session before linking. This helper never authenticates a request.
func ContinueOAuthFormPost(w http.ResponseWriter, r *http.Request, action, state, code string) (bool, error) {
	return continueOAuthFormPost(w, r, action, state, code, rand.Reader)
}

// continueOAuthFormPost keeps entropy failure testable while production always uses crypto/rand.Reader.
func continueOAuthFormPost(w http.ResponseWriter, r *http.Request, action, state, code string, entropy io.Reader) (bool, error) {
	if r.Method != http.MethodPost {
		return false, nil
	}
	if err := r.ParseForm(); err != nil {
		return false, ErrInvalidOAuthFormPost
	}
	if r.PostForm.Get(oauthFormPostResumeField) == "1" {
		return false, nil
	}
	parsed, err := url.Parse(action)
	if err != nil || !strings.HasPrefix(action, "/") || strings.HasPrefix(action, "//") || strings.ContainsAny(action, "\\\r\n?#") || parsed.IsAbs() || parsed.Host != "" || parsed.User != nil || state == "" || code == "" || len(state) > 1024 || len(code) > 32768 {
		return false, ErrInvalidOAuthFormPost
	}
	random := make([]byte, 32)
	if _, err := io.ReadFull(entropy, random); err != nil {
		return false, ErrOAuthFormPostUnavailable
	}
	nonce := base64.RawURLEncoding.EncodeToString(random)
	data := struct{ Action, State, Code, Nonce string }{Action: action, State: state, Code: code, Nonce: nonce}
	headers := w.Header()
	headers.Set("Cache-Control", "no-store")
	headers.Set("Pragma", "no-cache")
	headers.Set("Content-Type", "text/html; charset=utf-8")
	headers.Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	headers.Set("Referrer-Policy", "no-referrer")
	headers.Set("X-Frame-Options", "DENY")
	headers.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if err := oauthFormPostTemplate.Execute(w, data); err != nil {
		return true, ErrOAuthFormPostUnavailable
	}
	return true, nil
}

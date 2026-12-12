package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"

	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/authweb"
	"github.com/goforj/auth/oauth"
)

// fakeProvider keeps one authorization exchange in process and never contacts a real provider.
// Production applications use a configured oauth.Provider such as oauth.NewGitHub instead.
type fakeProvider struct {
	state       oauth.State
	redirectURI string
	used        bool
}

// Name identifies the durable namespace for the fake provider's subject.
func (*fakeProvider) Name() string { return "offline" }

// Enabled allows this credential-free demonstration to run offline.
func (*fakeProvider) Enabled() bool { return true }

// AuthCodeURL retains private exchange inputs and exposes only the public PKCE challenge.
func (provider *fakeProvider) AuthCodeURL(state *oauth.State, redirectURI string) (string, error) {
	provider.state, provider.redirectURI, provider.used = *state, redirectURI, false
	challenge := sha256.Sum256([]byte(state.CodeVerifier))
	query := url.Values{
		"state": {state.State}, "redirect_uri": {redirectURI},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"}, "nonce": {state.Nonce},
	}
	return "https://offline.example.test/authorize?" + query.Encode(), nil
}

// roundTrip carries a secure browser binding through a simulated provider redirect.
func (provider *fakeProvider) roundTrip(start authgorm.OAuthStart) (authgorm.OAuthCompleteInput, error) {
	cookies := authweb.Cookies{}
	outbound := httptest.NewRecorder()
	// example:write-binding
	cookies.WriteOAuthBinding(outbound, start.State, start.BrowserBinding, start.ExpiresAt)
	// example:end-write-binding
	http.Redirect(outbound, httptest.NewRequest(http.MethodGet, "https://app.example.test/provider", nil), start.AuthorizationURL, http.StatusFound)
	callback, err := provider.authorize(outbound.Header().Get("Location"))
	if err != nil {
		return authgorm.OAuthCompleteInput{}, err
	}
	for _, cookie := range outbound.Result().Cookies() {
		callback.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	// example:take-binding
	query := callback.URL.Query()
	binding, err := cookies.TakeOAuthBinding(response, callback, query.Get("state"))
	if err != nil {
		return authgorm.OAuthCompleteInput{}, err
	}
	return authgorm.OAuthCompleteInput{State: query.Get("state"), Code: query.Get("code"), BrowserBinding: binding}, nil
	// example:end-take-binding
}

// authorize simulates consent and a browser GET callback without opening a network connection.
func (provider *fakeProvider) authorize(authorizationURL string) (*http.Request, error) {
	endpoint, err := url.Parse(authorizationURL)
	if err != nil {
		return nil, err
	}
	if endpoint.Query().Get("state") != provider.state.State || endpoint.Query().Get("redirect_uri") != provider.redirectURI {
		return nil, oauth.ErrInvalidCallback
	}
	query := url.Values{"state": {provider.state.State}, "code": {"fake-one-time-code"}}
	return http.NewRequest(http.MethodGet, provider.redirectURI+"?"+query.Encode(), nil)
}

// ResolveIdentity validates the fake exchange and supplies a stable subject independent of email.
func (provider *fakeProvider) ResolveIdentity(ctx context.Context, callback oauth.Callback) (oauth.Identity, error) {
	if err := ctx.Err(); err != nil {
		return oauth.Identity{}, err
	}
	if provider.used || callback.Code != "fake-one-time-code" || callback.State != provider.state.State ||
		callback.RedirectURI != provider.redirectURI || callback.CodeVerifier != provider.state.CodeVerifier || callback.Nonce != provider.state.Nonce {
		return oauth.Identity{}, errors.New("fake provider rejected callback")
	}
	provider.used = true
	return oauth.Identity{Provider: provider.Name(), Subject: "alice-subject", Email: "alice@provider.example.test", EmailVerified: true}, nil
}

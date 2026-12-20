package authapp

import (
	"context"
	"errors"
	"strings"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authweb"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/oauthflow"
	"github.com/goforj/auth/ormauth"
	"goforj.dev/env/v3"
	"goforj.dev/orm"
	"goforj.dev/web"
)

// projectProvider preserves existing custom provider implementations.
type projectProvider struct{ OAuthProvider }

// AuthCodeURL translates the provider request without exposing browser binding.
func (p projectProvider) AuthCodeURL(st *oauth.State, uri string) (string, error) {
	return p.OAuthProvider.AuthCodeURL(&OAuthStateToken{Provider: p.Name(), State: st.State, Nonce: st.Nonce, CodeVerifier: st.CodeVerifier}, uri)
}

// ResolveIdentity preserves the provider's verified profile.
func (p projectProvider) ResolveIdentity(ctx context.Context, c oauth.Callback) (oauth.Identity, error) {
	i, err := p.OAuthProvider.ResolveIdentity(ctx, OAuthCallback(c))
	return oauth.Identity(i), err
}

// providerFlow binds callbacks to the configured App origin.
func (s *Service) providerFlow() (*oauthflow.Flow, error) {
	store := s.store().WithCreateAccount(func(ctx context.Context, tx orm.DB, a ormauth.NewAccount) (int64, error) {
		if a.PasswordHash == "" {
			a.PasswordHash = invalidPasswordHash
		}
		if s.options.CreateAccount != nil {
			return s.options.CreateAccount(ctx, tx, a)
		}
		return ormauth.CreateAccount(ctx, tx, a)
	})
	appID := s.options.AppID
	if appID == "" {
		appID = env.Get("APP_NAME", "app")
	}
	callback := s.options.CallbackURI
	if callback == nil {
		origin := strings.TrimRight(env.Get("APP_URL", "http://localhost:8080"), "/")
		callback = func(provider string) string { return origin + "/api/v1/auth/oauth/" + provider + "/callback" }
	}
	return oauthflow.New(store, oauthflow.Options{
		AppID: appID, CallbackURI: callback,
		AllowSignup:    true,
		StateTTL:       oauthStateTTL(),
		SessionTTL:     s.refreshTTL(),
		SessionIdleTTL: s.sessionIdleTTL(),
	})
}

// providerError preserves controller error handling.
func providerError(err error) error {
	switch {
	case errors.Is(err, oauthflow.ErrState):
		return ErrInvalidOAuthState
	case errors.Is(err, oauthflow.ErrUnauthorized):
		return ErrUnauthorized
	case errors.Is(err, oauthflow.ErrLinkRequired):
		return ErrIdentityLinkRequired
	case errors.Is(err, oauthflow.ErrAlreadyLinked):
		return ErrIdentityAlreadyLinked
	case errors.Is(err, oauthflow.ErrLastAuthMethod):
		return ErrLastAuthMethod
	case errors.Is(err, oauthflow.ErrIdentityNotFound):
		return ErrIdentityNotFound
	default:
		return err
	}
}

// BeginOAuthLogin starts a new account session.
func (s *Service) BeginOAuthLogin(r web.Context, name string) (_ string, outErr error) {
	defer s.observe("oauth_login_start", name, &outErr)()
	return s.beginOAuth(r, name, nil)
}

// BeginOAuthLink requires the initiating signed session.
func (s *Service) BeginOAuthLink(r web.Context, name string) (_ string, outErr error) {
	defer s.observe("oauth_link_start", name, &outErr)()
	a, err := s.parseAccessToken(cookieValue(r, AccessCookieName))
	if err != nil {
		return "", ErrUnauthorized
	}
	return s.beginOAuth(r, name, &auth.Principal{AccountID: a.AccountID, SessionID: a.SessionID})
}

// beginOAuth keeps the browser proof out of provider URLs.
func (s *Service) beginOAuth(r web.Context, name string, link *auth.Principal) (string, error) {
	p, ok := s.providers.ByName(name)
	if !ok || !p.Enabled() {
		return "", ErrProviderDisabled
	}
	f, err := s.providerFlow()
	if err != nil {
		return "", err
	}
	st, err := f.Begin(r.Context(), projectProvider{p}, oauthflow.StartInput{RedirectTo: r.Query("next"), Link: link})
	if err != nil {
		return "", providerError(err)
	}
	cookies := authweb.Cookies{AllowHTTP: !resolveCookieSecure(r)}
	cookies.WriteOAuthBinding(r.ResponseWriter(), st.State, st.BrowserBinding, st.ExpiresAt)
	return st.AuthorizationURL, nil
}

// CompleteOAuthCallback issues app cookies only after the database commit.
func (s *Service) CompleteOAuthCallback(r web.Context, name, state, code string) (_ *OAuthCompletionResult, outErr error) {
	defer s.observe("oauth_callback", name, &outErr)()
	p, ok := s.providers.ByName(name)
	if !ok || !p.Enabled() {
		return nil, ErrProviderDisabled
	}
	f, err := s.providerFlow()
	if err != nil {
		return nil, err
	}
	cookies := authweb.Cookies{AllowHTTP: !resolveCookieSecure(r)}
	binding, err := cookies.TakeOAuthBinding(r.ResponseWriter(), r.Request(), state)
	if err != nil {
		return nil, ErrInvalidOAuthState
	}
	in := oauthflow.CompleteInput{State: state, Code: code, BrowserBinding: binding, UserAgent: r.Request().UserAgent(), IPAddress: r.RealIP()}
	if a, err := s.parseAccessToken(cookieValue(r, AccessCookieName)); err == nil {
		in.Principal = auth.Principal{AccountID: a.AccountID, SessionID: a.SessionID}
	}
	signer, err := s.signer()
	if err != nil {
		return nil, err
	}
	result, pair, err := f.CompleteBrowser(r.Context(), projectProvider{p}, in, signer, s.accessTTL())
	if err != nil {
		return nil, providerError(err)
	}
	out := &OAuthCompletionResult{RedirectTo: result.RedirectTo, Linked: result.Linked}
	out.User, err = s.usersByIDFresh(r.Context(), result.AccountID)
	if err != nil {
		return nil, err
	}
	out.Identity, err = s.identitiesByProviderSubject(r.Context(), result.Identity.Provider, result.Identity.ProviderSubject)
	if err != nil {
		return nil, err
	}
	if !out.Linked {
		out.Tokens, err = appTokens(pair)
	}
	return out, err
}

// FindOrCreateUserFromProviderIdentity retains the Project's trusted provisioning API.
func (s *Service) FindOrCreateUserFromProviderIdentity(ctx context.Context, i ProviderIdentity) (*User, *AuthIdentity, bool, error) {
	f, err := s.providerFlow()
	if err != nil {
		return nil, nil, false, err
	}
	result, err := f.Trusted().Provision(ctx, oauth.Identity(i))
	if errors.Is(err, oauthflow.ErrLinkRequired) {
		matched, lookupErr := s.usersByEmail(ctx, i.Email)
		if lookupErr != nil {
			return nil, nil, false, lookupErr
		}
		return matched, nil, false, ErrIdentityLinkRequired
	}
	if err != nil {
		return nil, nil, false, providerError(err)
	}
	u, err := s.usersByIDFresh(ctx, result.AccountID)
	if err != nil {
		return nil, nil, false, err
	}
	identity, err := s.identitiesByProviderSubject(ctx, result.Identity.Provider, result.Identity.ProviderSubject)
	return u, identity, result.Created, err
}

// LinkIdentity retains the trusted account API for server-side callers.
func (s *Service) LinkIdentity(ctx context.Context, id int64, i ProviderIdentity) (*AuthIdentity, error) {
	f, err := s.providerFlow()
	if err != nil {
		return nil, err
	}
	linked, err := f.Trusted().LinkAccount(ctx, id, oauth.Identity(i))
	if err != nil {
		return nil, providerError(err)
	}
	if _, err := s.usersByIDFresh(ctx, id); err != nil {
		return nil, err
	}
	return s.identitiesByProviderSubject(ctx, linked.Provider, linked.ProviderSubject)
}

// UnlinkIdentity enforces the library's last authentication method policy.
func (s *Service) UnlinkIdentity(ctx context.Context, id int64, p, subject string) error {
	f, err := s.providerFlow()
	if err != nil {
		return err
	}
	return providerError(f.Trusted().UnlinkAccount(ctx, id, p, subject))
}

// Identities returns the existing app projection.
func (s *Service) Identities(id int64) ([]AuthIdentity, error) {
	return s.identitiesByUserID(context.Background(), id)
}

// AuthenticateWithProvider preserves the server-side callback API.
func (s *Service) AuthenticateWithProvider(ctx context.Context, p OAuthProvider, c OAuthCallback, ua, ip string) (*User, *AuthIdentity, SessionTokens, error) {
	signer, err := s.signer()
	if err != nil {
		return nil, nil, SessionTokens{}, err
	}
	f, err := s.providerFlow()
	if err != nil {
		return nil, nil, SessionTokens{}, err
	}
	result, err := f.Trusted().Authenticate(ctx, projectProvider{p}, oauth.Callback(c), ua, ip)
	if err != nil {
		return nil, nil, SessionTokens{}, providerError(err)
	}
	pair, err := result.Login.Sign(signer, s.accessTTL())
	if err != nil {
		return nil, nil, SessionTokens{}, err
	}
	u, err := s.usersByIDFresh(ctx, result.AccountID)
	if err != nil {
		return nil, nil, SessionTokens{}, err
	}
	identity, err := s.identitiesByProviderSubject(ctx, result.Identity.Provider, result.Identity.ProviderSubject)
	if err != nil {
		return nil, nil, SessionTokens{}, err
	}
	tokens, err := appTokens(pair)
	return u, identity, tokens, err
}

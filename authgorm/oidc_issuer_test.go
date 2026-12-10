package authgorm_test

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/internal/oidctest"
	"github.com/goforj/auth/oauth"
)

// storageOIDCClient uses the actual discovered provider without live network dependencies.
func storageOIDCClient(t *testing.T, issuer *oidctest.Issuer) *oauth.Client {
	t.Helper()
	client, err := oauth.NewOIDC(context.Background(), oauth.OIDCConfig{Name: "corporate", Issuer: issuer.Server.URL, ClientID: "client", ClientSecret: "secret", HTTPClient: issuer.Server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// issuerNonce mirrors the nonce a real issuer receives in its authorization request.
func issuerNonce(t *testing.T, issuer *oidctest.Issuer, start authgorm.OAuthStart) {
	t.Helper()
	parsed, err := url.Parse(start.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	nonce := parsed.Query().Get("nonce")
	if nonce == "" {
		t.Fatal("authorization request omitted nonce")
	}
	issuer.Claims["nonce"] = nonce
}

// TestOIDCIssuersLinkAndSignInSeparately proves identical provider names and raw subjects cannot collide in storage.
func TestOIDCIssuersLinkAndSignInSeparately(t *testing.T) {
	db, flows, _ := newOAuthFixture(t)
	first, second := oidctest.New(t), oidctest.New(t)
	providers := []*oauth.Client{storageOIDCClient(t, first), storageOIDCClient(t, second)}
	issuers := []*oidctest.Issuer{first, second}
	principals := []auth.Principal{seedOAuthLocal(t, db, 1, "first@example.com", true), seedOAuthLocal(t, db, 2, "second@example.com", true)}
	subjects := make([]string, 2)
	for index, provider := range providers {
		start := startOAuth(t, flows, provider, &principals[index])
		issuerNonce(t, issuers[index], start)
		input := completeOAuthInput(start)
		input.Principal = principals[index]
		result, err := flows.Complete(context.Background(), provider, input)
		if err != nil {
			t.Fatal(err)
		}
		if !result.Linked || result.Created || result.AccountID != principals[index].AccountID {
			t.Fatal("issuer identity linked to the wrong local account")
		}
		subjects[index] = result.Identity.ProviderSubject
	}
	if subjects[0] == subjects[1] || oauthCount(t, db, "auth_identities") != 2 {
		t.Fatal("issuer namespaces collapsed in persisted identities")
	}
	for index, provider := range providers {
		start := startOAuth(t, flows, provider, nil)
		issuerNonce(t, issuers[index], start)
		result, err := flows.Complete(context.Background(), provider, completeOAuthInput(start))
		if err != nil {
			t.Fatal(err)
		}
		if result.Created || result.Linked || result.AccountID != principals[index].AccountID || result.Identity.ProviderSubject != subjects[index] || result.Login.Refresh.Encode() == "" {
			t.Fatal("issuer sign-in selected the wrong persisted identity")
		}
	}
	if oauthCount(t, db, "users") != 2 || oauthCount(t, db, "auth_identities") != 2 {
		t.Fatal("sign-in created duplicate accounts or identity links")
	}
}

// TestOIDCPendingStateRejectsIssuerReconfiguration refuses the old flow before a token request reaches the new issuer.
func TestOIDCPendingStateRejectsIssuerReconfiguration(t *testing.T) {
	db, flows, _ := newOAuthFixture(t)
	first, second := oidctest.New(t), oidctest.New(t)
	original, replacement := storageOIDCClient(t, first), storageOIDCClient(t, second)
	start := startOAuth(t, flows, original, nil)
	issuerNonce(t, second, start)
	if _, err := flows.Complete(context.Background(), replacement, completeOAuthInput(start)); !errors.Is(err, authgorm.ErrOAuthState) {
		t.Fatalf("issuer reconfiguration state error: %v", err)
	}
	if first.TokenCalls.Load() != 0 || second.TokenCalls.Load() != 0 || oauthCount(t, db, "users") != 0 || oauthCount(t, db, "auth_identities") != 0 {
		t.Fatal("reconfigured issuer received pending code or changed account storage")
	}
}

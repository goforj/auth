package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// TestOAuthDiagnosticsRedactSecrets covers value and pointer formatting plus default JSON diagnostics.
func TestOAuthDiagnosticsRedactSecrets(t *testing.T) {
	const marker = "private-oauth-fixture-marker"
	key := applePrivateKey(t)
	base := ClientConfig{ClientID: marker, AuthURL: "https://provider.example/authorize?private=" + marker, TokenURL: "https://provider.example/token?private=" + marker, HTTPClient: &http.Client{Transport: secretTransport(marker)}}
	github := GitHubConfig{ClientConfig: base, ClientSecret: marker}
	profile := ProfileConfig{ClientConfig: base, ClientSecret: marker, UserInfoURL: marker}
	google := GoogleConfig{ClientConfig: base, ClientSecret: marker}
	microsoft := MicrosoftConfig{ClientConfig: base, ClientSecret: marker}
	apple := AppleConfig{ClientConfig: base, TeamID: marker, KeyID: marker, PrivateKey: key}
	custom := CustomConfig{ClientConfig: base, Name: "custom", ClientSecret: marker, ResolveProfile: func(context.Context, string) (Identity, error) { return Identity{}, nil }}
	client := NewGitHub(github)
	state := State{State: marker, CodeVerifier: marker, Nonce: marker}
	callback := Callback{Code: marker, State: marker, RedirectURI: marker, CodeVerifier: marker, Nonce: marker}
	identity := Identity{Provider: "provider", Subject: "subject", AccessToken: marker, RefreshToken: marker, RawProfileJSON: marker}
	values := []any{base, &base, profile, &profile, github, &github, google, &google, microsoft, &microsoft, apple, &apple, custom, &custom, *client, client, state, &state, callback, &callback, identity, &identity}
	for _, value := range values {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			got := fmt.Sprintf(format, value)
			if strings.Contains(got, marker) || strings.Contains(got, key.D.String()) {
				t.Fatalf("%T diagnostic exposes credentials with %s", value, format)
			}
		}
		got, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("%T diagnostic JSON: %v", value, err)
		}
		if strings.Contains(string(got), marker) || strings.Contains(string(got), key.D.String()) {
			t.Fatalf("%T JSON diagnostic exposes credentials", value)
		}
	}
	// Explicit credential-bearing fields remain available for the authorized provider exchange.
	if client.secret != marker || github.ClientSecret != marker || identity.AccessToken != marker || state.State != marker || callback.Code != marker || apple.PrivateKey != key {
		t.Fatal("redaction changed explicit credential access")
	}
}

// secretTransport demonstrates an injected transport whose diagnostics contain sensitive configuration.
type secretTransport string

// RoundTrip prevents the diagnostic test from making any network calls.
func (secretTransport) RoundTrip(*http.Request) (*http.Response, error) {
	panic("diagnostic test must not call the network")
}

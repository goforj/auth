package oauthflow

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/goforj/auth"
)

// TestClaimScope checks exact scope even when a database collation treats different keys as equal.
func TestClaimScope(t *testing.T) {
	owner := auth.Principal{AccountID: 3, SessionID: "Browser"}
	c := Claim{Provider: "staff", State: "Proof", BrowserBindingHash: "Digest", AppID: "Portal", CallbackURI: "https://app.test/Callback", Principal: owner}
	s := StateRecord{Provider: c.Provider, State: c.State, BrowserBindingHash: c.BrowserBindingHash, AppID: c.AppID, CallbackURI: c.CallbackURI, Nonce: "nonce", CodeVerifier: "verifier"}
	if !c.matches(s) {
		t.Fatal("login denied")
	}
	s.LinkSessionID = owner.SessionID
	if c.matches(s) {
		t.Fatal("partial link accepted")
	}
	s.LinkUserID = &owner.AccountID
	if !c.matches(s) {
		t.Fatal("link denied")
	}
	for name, change := range map[string]func(*StateRecord){
		"provider": func(r *StateRecord) { r.Provider = "Staff" },
		"state":    func(r *StateRecord) { r.State = "proof" },
		"digest":   func(r *StateRecord) { r.BrowserBindingHash = "digest" },
		"app":      func(r *StateRecord) { r.AppID = "portal" },
		"callback": func(r *StateRecord) { r.CallbackURI = "https://app.test/callback" },
		"nonce":    func(r *StateRecord) { r.Nonce = "" },
		"verifier": func(r *StateRecord) { r.CodeVerifier = "" },
		"session":  func(r *StateRecord) { r.LinkSessionID = "browser" },
		"account":  func(r *StateRecord) { id := int64(4); r.LinkUserID = &id },
	} {
		bad := s
		change(&bad)
		if c.matches(bad) {
			t.Errorf("accepted mismatched %s", name)
		}
	}
}

// TestDiagnostics keeps the callback proof private across the adapter boundary.
func TestDiagnostics(t *testing.T) {
	for _, v := range []any{Claim{State: "private"}, StateRecord{CodeVerifier: "private"}, Start{BrowserBinding: "private"}, CompleteInput{Code: "private"}, StartInput{RedirectTo: "private"}, Result{RedirectTo: "private"}} {
		data, err := json.Marshal(v)
		if err != nil || string(data) != "{}" || strings.Contains(fmt.Sprintf("%v %#v", v, v), "private") {
			t.Errorf("leaked %T", v)
		}
	}
}

// foldedStore simulates a case-insensitive unique index on provider subjects.
type foldedStore struct{ Tx }

// Identity returns the original key even when the database considered another key equal.
func (foldedStore) Identity(string, string, bool) (Identity, error) {
	return Identity{Provider: "directory", ProviderSubject: "CaseSensitive"}, nil
}

// TestExternalKey checks exact provider identity before either reading or mutating an account.
func TestExternalKey(t *testing.T) {
	for _, lock := range []bool{false, true} {
		if _, err := readIdentity(foldedStore{}, "directory", "casesensitive", lock); err != ErrAlreadyLinked {
			t.Fatal("accepted a different provider subject")
		}
		if _, err := readIdentity(foldedStore{}, "Directory", "CaseSensitive", lock); err != ErrAlreadyLinked {
			t.Fatal("accepted a different provider")
		}
		if _, err := readIdentity(foldedStore{}, "directory", "CaseSensitive", lock); err != nil {
			t.Fatal(err)
		}
	}
}

package nativeorm

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authorm"
	"github.com/goforj/auth/authweb"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/oauthflow"
	"github.com/goforj/auth/session"
)

// discordFixture serves only the provider side so the real client must exchange
// each code with its original verifier before it can read the profile.
func discordFixture(t *testing.T, callback string) oauth.Provider {
	t.Helper()
	var challenges sync.Map
	token := rand.Text()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("redirect_uri") != callback || q.Get("client_id") != "test-app" ||
			q.Get("response_type") != "code" || q.Get("state") == "" ||
			q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
			http.Error(w, "invalid authorization request", 400)
			return
		}
		code := rand.Text()
		challenges.Store(code, q.Get("code_challenge"))
		params := url.Values{"state": {q.Get("state")}, "code": {code}}
		http.Redirect(w, r, callback+"?"+params.Encode(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		challenge, ok := challenges.LoadAndDelete(r.PostFormValue("code"))
		verifier := r.PostFormValue("code_verifier")
		digest := sha256.Sum256([]byte(verifier))
		if !ok || verifier == "" || challenge != base64.RawURLEncoding.EncodeToString(digest[:]) ||
			r.PostFormValue("grant_type") != "authorization_code" || r.PostFormValue("redirect_uri") != callback {
			http.Error(w, "invalid exchange", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"%s","token_type":"Bearer"}`, token)
	})
	mux.HandleFunc("GET /profile", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"93412","username":"River","email":"river@example.test","verified":true}`)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	// Keep the app's host-only cookies off the provider's origin.
	return oauth.NewDiscord(oauth.ProfileConfig{
		ClientConfig: oauth.ClientConfig{
			ClientID: "test-app",
			AuthURL:  strings.Replace(server.URL, "127.0.0.1", "localhost", 1) + "/authorize",
			TokenURL: server.URL + "/token",
		},
		ClientSecret: rand.Text(),
		UserInfoURL:  server.URL + "/profile",
	})
}

// oauthSite joins the production flow, cookie helpers and ORM middleware over HTTP.
func oauthSite(t *testing.T) string {
	t.Helper()
	db := openFixture(t)
	key, err := session.NewAccessTokens([]byte(rand.Text()))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	site := httptest.NewUnstartedServer(mux)
	callback := "http://" + site.Listener.Addr().String() + "/callback"
	provider := discordFixture(t, callback)
	store := newStore(db)
	flow, err := oauthflow.New(store, oauthflow.Options{
		AppID:       "browser-test",
		CallbackURI: func(string) string { return callback },
		AllowSignup: true,
		SessionTTL:  time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	cookies := authweb.Cookies{AllowHTTP: true}
	mux.HandleFunc("GET /start", func(w http.ResponseWriter, r *http.Request) {
		start, err := flow.Begin(r.Context(), provider, oauthflow.StartInput{})
		if err != nil {
			http.Error(w, "begin failed", 500)
			return
		}
		cookies.WriteOAuthBinding(w, start.State, start.BrowserBinding, start.ExpiresAt)
		http.Redirect(w, r, start.AuthorizationURL, http.StatusFound)
	})
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		binding, err := cookies.TakeOAuthBinding(w, r, q.Get("state"))
		if err != nil {
			http.Error(w, "missing binding", 400)
			return
		}
		_, pair, err := flow.CompleteBrowser(r.Context(), provider, oauthflow.CompleteInput{
			State:          q.Get("state"),
			Code:           q.Get("code"),
			BrowserBinding: binding,
			UserAgent:      r.UserAgent(),
		}, key, 15*time.Minute)
		if err != nil {
			http.Error(w, "completion failed", 500)
			return
		}
		cookies.Write(w, pair)
		http.Redirect(w, r, "/me", http.StatusSeeOther)
	})
	browser := newStore(db).Browser(key, authorm.BrowserPolicy{})
	protect := authweb.Protect(cookies, browser.Authenticate, func(r *http.Request) session.Client {
		return session.Client{UserAgent: r.UserAgent()}
	})
	mux.Handle("GET /me", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, _ := auth.FromContext(r.Context())
		var id int64
		err := db.QueryRowContext(r.Context(), `SELECT user_id FROM auth_identities
   WHERE provider='discord' AND provider_subject='93412'`).Scan(&id)
		if err != nil || id != principal.AccountID {
			http.Error(w, "identity mismatch", 500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, id)
	})))
	site.Start()
	t.Cleanup(site.Close)
	return site.URL
}

// TestOAuthBrowser signs in from two independent cookie jars so a stale session
// cannot hide a broken return visit or a second account for the same subject.
func TestOAuthBrowser(t *testing.T) {
	site := oauthSite(t)
	var first int64
	for range 2 {
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		client := http.Client{Jar: jar, Timeout: 10 * time.Second}
		resp, err := client.Get(site + "/start")
		if err != nil {
			t.Fatal("OAuth redirect chain failed")
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || resp.Request.URL.String() != site+"/me" {
			t.Fatalf("OAuth ended at %s with status %d", resp.Request.URL.Path, resp.StatusCode)
		}
		id, err := strconv.ParseInt(string(body), 10, 64)
		if err != nil || id <= 0 || (first != 0 && first != id) {
			t.Fatal("expected the same persisted account on both visits")
		}
		first = id
	}
}

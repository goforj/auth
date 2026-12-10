// Package main demonstrates reusable browser authentication with an application-owned typed profile.
package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/authweb"
	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// schema belongs to this application and creates its disposable SQLite database.
//
//go:embed schema.sql
var schema string

// main runs the complete browser boundary against an isolated application-owned database.
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

// run enrolls a local account, signs it in, and uses its cookies on a protected route.
func run() error {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		return err
	}
	pool, err := db.DB()
	if err != nil {
		return err
	}
	defer pool.Close()
	pool.SetMaxOpenConns(1)
	if err := db.Exec(schema).Error; err != nil {
		return err
	}
	ctx := context.Background()
	open := func() (*gorm.DB, error) { return db, nil }
	enrollment := authgorm.NewEnrollment(open, auth.PasswordPolicy{MinLength: 12})
	credentials := auth.LocalCredentials{
		Username: "alice", DisplayName: "Alice", Email: "alice@example.test",
		Password: "example-only password", Active: true,
	}
	if _, err := enrollment.CreateLocal(ctx, credentials, authgorm.CreateAccount); err != nil {
		return err
	}
	const idle = 30 * time.Minute
	const accessTTL = 15 * time.Minute
	// The example uses a disposable key. Deployed replicas load the same persistent key.
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	signer, err := session.NewAccessTokens(key[:])
	if err != nil {
		return err
	}
	cookies := authweb.Cookies{}
	mux := http.NewServeMux()
	// example:login
	login := authgorm.NewLocalAuthentication(open, authgorm.DefaultLocalAccounts, auth.LoginPolicy{}).
		WithBrowserSessions(idle)
	authenticate := func(ctx context.Context, input auth.LoginInput) (string, authweb.SessionTokens, error) {
		result, err := login.Authenticate(ctx, input)
		if err != nil {
			return "", authweb.SessionTokens{}, err
		}
		expires := time.Now().Add(accessTTL)
		access, err := signer.Sign(session.Access{
			AccountID: result.AccountID, SessionID: result.Refresh.SessionID(),
			Username: result.Username, ExpiresAt: expires,
		})
		if err != nil {
			return "", authweb.SessionTokens{}, err
		}
		return result.Username, authweb.SessionTokens{
			AccessToken: access, AccessExpiresAt: expires,
			RefreshToken: result.Refresh.Encode(), RefreshExpiresAt: result.ExpiresAt,
		}, nil
	}
	// example:http-login
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		client := directClient(r)
		err := authweb.Login(authweb.JSON(w, r), auth.GrantClient(client), authenticate,
			func(pair authweb.SessionTokens) { cookies.Write(w, pair) },
			func() { cookies.Clear(w) })
		if err != nil {
			log.Print("could not write login response")
		}
	})
	// example:protected
	browser := authgorm.NewBrowserAuthentication(open, authgorm.DefaultBrowserAccounts(db), signer,
		authgorm.BrowserPolicy{AccessTTL: accessTTL, SessionTTL: 24 * time.Hour, IdleTTL: idle})
	protect := authweb.Protect(cookies, browser.Authenticate, directClient)
	mux.Handle("GET /me", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		profile, _ := authweb.ProfileFromContext[authgorm.BrowserProfile](r.Context())
		fmt.Fprintln(w, profile.DisplayName)
	})))
	// example:middleware
	sessions := gormsession.New(open, idle)
	mux.Handle("POST /logout", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, _ := auth.FromContext(r.Context())
		if err := sessions.Revoke(r.Context(), principal.AccountID, principal.SessionID); err != nil {
			http.Error(w, "logout unavailable", http.StatusInternalServerError)
			return
		}
		cookies.Clear(w)
		w.WriteHeader(http.StatusNoContent)
	})))
	// example:end
	if _, err := visit(mux, "GET", "/me", "", nil, http.StatusUnauthorized); err != nil {
		return err
	}
	payload := `{"login":"alice@example.test","password":"example-only password"}`
	signedIn, err := visit(mux, "POST", "/login", payload, nil, http.StatusOK)
	if err != nil {
		return err
	}
	var profile struct{ User string }
	if err := json.Unmarshal(signedIn.Body.Bytes(), &profile); err != nil {
		return err
	}
	fmt.Println("Signed in as", profile.User)
	// Signed in as alice
	issued := signedIn.Result().Cookies()
	me, err := visit(mux, "GET", "/me", "", issued, http.StatusOK)
	if err != nil {
		return err
	}
	fmt.Print("Profile: ", me.Body.String())
	// Profile: Alice
	if _, err := visit(mux, "POST", "/logout", "", issued, http.StatusNoContent); err != nil {
		return err
	}
	// Resend the original cookies to verify that the stored session was revoked.
	_, err = visit(mux, "GET", "/me", "", issued, http.StatusUnauthorized)
	return err
}

// visit dispatches an HTTPS request through the same mux a deployed server would use.
func visit(mux *http.ServeMux, method, path, body string, credentials []*http.Cookie, expected int) (*httptest.ResponseRecorder, error) {
	r := httptest.NewRequest(method, "https://app.example.test"+path, strings.NewReader(body))
	r.Header.Set("User-Agent", "Example browser")
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, cookie := range credentials {
		r.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, r)
	if response.Code != expected {
		return nil, fmt.Errorf("%s %s: got %d, want %d", method, path, response.Code, expected)
	}
	fmt.Println(method, path, response.Code)
	return response, nil
}

// directClient identifies the peer for an App that accepts connections directly.
func directClient(r *http.Request) session.Client {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	return session.Client{UserAgent: r.UserAgent(), IPAddress: ip}
}

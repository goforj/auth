package sqlsessions_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/authsql"
	"github.com/goforj/auth/authweb"
	"github.com/goforj/auth/oauth"
	"github.com/goforj/auth/oauthflow"
	"github.com/goforj/auth/oauthflow/oauthsql"
	"github.com/goforj/auth/session"
	"gorm.io/gorm"
)

// TestLoginAdapters runs both implementations against independent pools and real database constraints.
func TestLoginAdapters(t *testing.T) {
	for _, name := range []string{"postgres", "gorm-postgres", "gorm-mysql"} {
		t.Run(name, func(t *testing.T) {
			dialect := strings.TrimPrefix(name, "gorm-")
			dsn := os.Getenv("SQLSESSIONS_" + strings.ToUpper(dialect) + "_DSN")
			if dsn == "" {
				t.Skip("set SQLSESSIONS database DSNs")
			}
			db, other := transactionDB(t, dialect, dsn, true)
			if dialect == "mysql" {
				var n int64
				err := db.Raw("SELECT count(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='auth_sessions' AND column_name IN ('expires_at','absolute_expires_at') AND datetime_precision=6").Scan(&n).Error
				if err != nil || n != 2 {
					t.Fatalf("session deadline precision: %d %v", n, err)
				}
			}
			adapter := func(db *gorm.DB) auth.BrowserStore {
				if name == "postgres" {
					pool, err := db.DB()
					if err != nil {
						t.Fatal(err)
					}
					return authsql.Postgres(pool)
				}
				return authgorm.New(db)
			}
			store, peer := adapter(db), adapter(other)
			key, err := session.NewAccessTokens([]byte("0123456789abcdef0123456789abcdef"))
			if err != nil {
				t.Fatal(err)
			}
			t.Run("browser", func(t *testing.T) { checkRoutes(t, db, store, key) })
			t.Run("rollback", func(t *testing.T) { checkRollback(t, dialect, db, other, store, key) })
			t.Run("race", func(t *testing.T) { checkAdapterRotation(t, db, store, peer, key) })
			t.Run("pending refresh", func(t *testing.T) { checkPendingRefresh(t, db, other, store, key) })
			t.Run("sliding", func(t *testing.T) { checkSliding(t, db, other, store, peer, key) })
			t.Run("expiry", func(t *testing.T) { checkFixedExpiry(t, db, store, key) })
			t.Run("stale password", func(t *testing.T) { checkStale(t, db, other, store) })
			t.Run("exact credential", func(t *testing.T) { checkExactCredential(t, db, other, store) })
			t.Run("denials", func(t *testing.T) { checkDenials(t, db, store, peer) })
			t.Run("provider", func(t *testing.T) { checkProviderAdapters(t, name, db, other, peer, key) })
			t.Run("eligibility", func(t *testing.T) { checkEligibility(t, name, db, other, key) })
			t.Run("staff", func(t *testing.T) { checkStaff(t, name, db, other, key) })
		})
	}
}

// checkRoutes runs the exact same HTTP handlers and cookie policy over both adapters.
func checkRoutes(t *testing.T, db *gorm.DB, store auth.BrowserStore, key *session.AccessTokens) {
	_, in := transactionAccount(t, db, "routes")
	browser := auth.NewBrowser(store, key).WithPolicy(auth.LoginPolicy{SessionTTL: 2 * time.Hour}, 0)
	cookies := authweb.Cookies{}
	client := func(r *http.Request) session.Client {
		return session.Client{IPAddress: "127.0.0.1", UserAgent: r.UserAgent()}
	}
	protect := authweb.Protect(cookies, browser.Authenticate, client)
	mux := http.NewServeMux()
	mux.Handle("POST /login", authweb.LoginHandler(cookies, browser.Login, client))
	mux.Handle("POST /refresh", authweb.RefreshHandler(cookies, browser.Refresh, client))
	mux.Handle("POST /logout", protect(authweb.LogoutHandler(cookies, browser.Revoke)))
	mux.Handle("GET /me", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := authweb.ProfileFromContext[string](r.Context())
		if !ok || user != in.Login {
			w.WriteHeader(500)
		}
	})))
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	c := server.Client()
	for _, remember := range []bool{false, true} {
		c.Jar, _ = cookiejar.New(nil)
		call := func(path, body string, want int) int {
			t.Helper()
			method := "POST"
			if path == "/me" {
				method = "GET"
			}
			req, err := http.NewRequestWithContext(t.Context(), method, server.URL+path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			res, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != want {
				t.Fatalf("%s got %d want %d", path, res.StatusCode, want)
			}
			for _, cookie := range res.Cookies() {
				if cookie.Name == "auth_refresh" {
					return cookie.MaxAge
				}
			}
			return 0
		}
		call("/me", "", 401)
		initial := call("/login", fmt.Sprintf(`{"login":" ROUTES ","password":%q,"remember":%t}`, in.Password, remember), 200)
		call("/me", "", 200)
		after := call("/refresh", "", 204)
		want := 7200
		if remember {
			want = 30 * 86400
		}
		if initial < want-10 || initial > want || after > want || after < want-10 {
			t.Fatalf("unexpected lifetimes %d %d want %d", initial, after, want)
		}
		call("/logout", "", 204)
		call("/me", "", 401)
	}
}

// checkRollback observes provisional activity from a second pool after signing, insert and commit failures.
func checkRollback(t *testing.T, dialect string, db, other *gorm.DB, store auth.BrowserStore, key *session.AccessTokens) {
	id, in := transactionAccount(t, db, "rollback")
	check := func() {
		var count int64
		if err := other.Table("auth_sessions").Where("user_id=?", id).Count(&count).Error; err != nil || count != 0 {
			t.Fatalf("session persisted %d %v", count, err)
		}
		if err := other.Table("users").Where("id=? AND last_login_at IS NULL AND failed_login_attempts=1", id).Count(&count).Error; err != nil || count != 1 {
			t.Fatalf("account changed %d %v", count, err)
		}
		if err := other.Table("auth_login_attempts").Where("identifier=? AND failed_attempts=1", in.Login).Count(&count).Error; err != nil || count != 1 {
			t.Fatalf("tracker changed %d %v", count, err)
		}
	}
	bad := in
	bad.Password = "wrong"
	if _, err := auth.New(store).Authenticate(t.Context(), bad); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatal(err)
	}
	if name, pair, err := auth.NewBrowser(store, &session.AccessTokens{}).Login(t.Context(), in); !errors.Is(err, session.ErrInvalidAccess) || name != "" || pair != (session.TokenPair{}) {
		t.Fatalf("signing error %v", err)
	}
	check()
	drop := transactionConstraint(t, dialect, db, "reject_adapter", "user_agent <> 'transaction-browser'")
	if name, pair, err := auth.NewBrowser(store, key).Login(t.Context(), in); err == nil || name != "" || pair != (session.TokenPair{}) {
		t.Fatal("insert failure leaked credentials")
	}
	drop()
	check()
	if dialect == "postgres" {
		for _, stmt := range []string{"CREATE TABLE allowed_staff(id bigint PRIMARY KEY)", "ALTER TABLE auth_sessions ADD CONSTRAINT deferred_staff FOREIGN KEY(user_id) REFERENCES allowed_staff(id) DEFERRABLE INITIALLY DEFERRED NOT VALID"} {
			if err := db.Exec(stmt).Error; err != nil {
				t.Fatal(err)
			}
		}
		if name, pair, err := auth.NewBrowser(store, key).Login(t.Context(), in); err == nil || !strings.Contains(err.Error(), "deferred_staff") || name != "" || pair != (session.TokenPair{}) {
			t.Fatalf("deferred failure %v", err)
		}
		if err := db.Exec("ALTER TABLE auth_sessions DROP CONSTRAINT deferred_staff").Error; err != nil {
			t.Fatal(err)
		}
		check()
	}
}

// checkAdapterRotation proves single-use rotation and account eligibility with two independent connections.
func checkAdapterRotation(t *testing.T, db *gorm.DB, store, peer auth.BrowserStore, key *session.AccessTokens) {
	id, in := transactionAccount(t, db, "rotation")
	b := auth.NewBrowser(store, key)
	_, pair, err := b.Login(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.NewBrowser(store, &session.AccessTokens{}).Refresh(t.Context(), pair.RefreshToken, session.Client{}); !errors.Is(err, session.ErrInvalidAccess) {
		t.Fatal(err)
	}
	ch := make(chan error, 2)
	for _, instance := range []*auth.Browser{b, auth.NewBrowser(peer, key)} {
		go func() { _, err := instance.Refresh(t.Context(), pair.RefreshToken, session.Client{}); ch <- err }()
	}
	wins := 0
	for range 2 {
		err := <-ch
		if err == nil {
			wins++
		} else if !errors.Is(err, auth.ErrBrowserUnauthorized) {
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatalf("rotation winners %d", wins)
	}
	if err := db.Exec("UPDATE users SET active=false WHERE id=?", id).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := b.Authenticate(t.Context(), pair.AccessToken, "", session.Client{}); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatal(err)
	}
}

// changingPasswords simulates a concurrent reset after verification but before the transaction.
type changingPasswords struct {
	auth.Bcrypt
	replace func() error
}

// Verify schedules the competing write only after a successful password check.
func (p changingPasswords) Verify(hash, password string) (bool, error) {
	ok, err := p.Bcrypt.Verify(hash, password)
	if !ok || err != nil {
		return ok, err
	}
	return true, p.replace()
}

// checkStale proves an observed hash cannot complete after a concurrent reset.
func checkStale(t *testing.T, db, other *gorm.DB, store auth.BrowserStore) {
	id, in := transactionAccount(t, db, "stale")
	codec := changingPasswords{replace: func() error { return other.Exec("UPDATE users SET password_hash='replaced' WHERE id=?", id).Error }}
	if result, err := auth.New(store).WithPasswords(codec).Authenticate(t.Context(), in); !errors.Is(err, auth.ErrInvalidCredentials) || result.AccountID != 0 {
		t.Fatalf("stale credential accepted: %v", err)
	}
}

// checkDenials covers shared throttles and independent account locks under concurrent writers.
func checkDenials(t *testing.T, db *gorm.DB, store, peer auth.BrowserStore) {
	_, in := transactionAccount(t, db, "throttle")
	in.Password = "wrong"
	login := auth.New(store).WithPolicy(auth.LoginPolicy{RateLimitAttempts: 2})
	for _, want := range []error{auth.ErrInvalidCredentials, auth.ErrRateLimited, auth.ErrRateLimited} {
		if _, err := login.Authenticate(t.Context(), in); !errors.Is(err, want) {
			t.Fatalf("denial %v want %v", err, want)
		}
	}
	_, in = transactionAccount(t, db, "locked")
	ch := make(chan error, 2)
	for i, s := range []auth.BrowserStore{store, peer} {
		bad := in
		bad.Password = "wrong"
		bad.IPAddress = fmt.Sprintf("192.0.2.%d", i+1)
		go func() {
			_, err := auth.New(s).WithPolicy(auth.LoginPolicy{LockoutAttempts: 2}).Authenticate(t.Context(), bad)
			ch <- err
		}()
	}
	locked := 0
	for range 2 {
		err := <-ch
		if errors.Is(err, auth.ErrAccountLocked) {
			locked++
		} else if !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatal(err)
		}
	}
	if locked != 1 {
		t.Fatalf("lost failure increment: %d", locked)
	}
	if _, err := login.Authenticate(t.Context(), in); !errors.Is(err, auth.ErrAccountLocked) {
		t.Fatalf("locked account accepted: %v", err)
	}
}

// checkFixedExpiry verifies the stored deadline, token cap and authoritative expiry checks.
func checkFixedExpiry(t *testing.T, db *gorm.DB, store auth.BrowserStore, key *session.AccessTokens) {
	_, in := transactionAccount(t, db, "expiry")
	b := auth.NewBrowser(store, key).WithPolicy(auth.LoginPolicy{SessionTTL: time.Minute}, time.Hour)
	_, pair, err := b.Login(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	if !pair.AccessExpiresAt.Equal(pair.RefreshExpiresAt) {
		t.Fatal("access extends beyond session")
	}
	token, err := session.ParseRefreshToken(pair.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.ActiveSession(t.Context(), token.SessionID(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := b.WithIdleTimeout(time.Hour).Refresh(t.Context(), pair.RefreshToken, session.Client{})
	if err != nil {
		t.Fatal(err)
	}
	after, err := store.ActiveSession(t.Context(), token.SessionID(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	next := rotated.IssuedTokens()
	if !after.ExpiresAt.Equal(before.ExpiresAt) || !next.RefreshExpiresAt.Equal(before.ExpiresAt) || !next.AccessExpiresAt.Equal(before.ExpiresAt) {
		t.Fatal("refresh changed the deadline")
	}
	if err := db.Exec("UPDATE auth_sessions SET expires_at=? WHERE id=?", time.Now().Add(-time.Minute), token.SessionID()).Error; err != nil {
		t.Fatal(err)
	}
	if _, err = b.Authenticate(t.Context(), next.AccessToken, "", session.Client{}); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("expired access: %v", err)
	}
	if _, err = b.Refresh(t.Context(), next.RefreshToken, session.Client{}); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("expired refresh: %v", err)
	}
}

// checkSliding rotates from a second App with different settings and simulates elapsed time without sleeping.
func checkSliding(t *testing.T, db, other *gorm.DB, store, peer auth.BrowserStore, key *session.AccessTokens) {
	ctx := t.Context()
	_, in := transactionAccount(t, db, "sliding")
	in.Remember = true
	fixed := auth.NewBrowser(store, key).WithPolicy(auth.LoginPolicy{SessionTTL: time.Hour, RememberTTL: 4 * time.Hour}, time.Hour)
	login := fixed.WithIdleTimeout(20 * time.Minute)
	client := session.Client{}
	_, pair, err := login.Login(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseRefreshToken(pair.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	read := func() auth.ActiveSession {
		t.Helper()
		a, err := peer.ActiveSession(ctx, token.SessionID(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	before := read()
	if err := store.RotateDigest(ctx, before, "unused", time.Now().Add(-time.Minute), client); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("expired successor: %v", err)
	}
	if before.IdleTimeout != 20*time.Minute || before.AbsoluteExpiresAt == nil || before.AbsoluteExpiresAt.Sub(before.ExpiresAt) != 220*time.Minute || !pair.AccessExpiresAt.Equal(pair.RefreshExpiresAt) {
		t.Fatalf("unexpected login limits %v %v", before.IdleTimeout, before.AbsoluteExpiresAt)
	}
	update := func(stmt string, args ...any) {
		t.Helper()
		if err := other.Exec("UPDATE auth_sessions SET "+stmt+" WHERE id=?", append(args, token.SessionID())...).Error; err != nil {
			t.Fatal(err)
		}
	}
	update("expires_at=?", time.Now().UTC().Add(time.Minute))
	shorter := read()
	replica := auth.NewBrowser(peer, key)
	if _, err := replica.Authenticate(ctx, pair.AccessToken, "", client); err != nil {
		t.Fatal(err)
	}
	if !read().ExpiresAt.Equal(shorter.ExpiresAt) {
		t.Fatal("protected read renewed session")
	}
	if _, err := auth.NewBrowser(peer, &session.AccessTokens{}).Refresh(ctx, pair.RefreshToken, client); !errors.Is(err, session.ErrInvalidAccess) {
		t.Fatal(err)
	}
	if !read().ExpiresAt.Equal(shorter.ExpiresAt) {
		t.Fatal("failed signing renewed session")
	}
	rotated, err := replica.Refresh(ctx, pair.RefreshToken, client)
	if err != nil {
		t.Fatal(err)
	}
	after := read()
	next := rotated.IssuedTokens()
	if !after.ExpiresAt.After(shorter.ExpiresAt) || !after.AbsoluteExpiresAt.Equal(*before.AbsoluteExpiresAt) || time.Until(after.ExpiresAt) < 19*time.Minute || time.Until(after.ExpiresAt) > 20*time.Minute || after.ExpiresAt.Sub(next.RefreshExpiresAt).Abs() > time.Microsecond {
		t.Fatal("renewal ignored persisted policy")
	}
	update("expires_at=?,absolute_expires_at=?", time.Now().UTC().Add(time.Minute), time.Now().UTC().Add(2*time.Minute))
	capped := read()
	result, err := login.Refresh(ctx, next.RefreshToken, client)
	if err != nil {
		t.Fatal(err)
	}
	last := result.IssuedTokens()
	if !last.RefreshExpiresAt.Equal(*capped.AbsoluteExpiresAt) || !last.AccessExpiresAt.Equal(last.RefreshExpiresAt) || !read().ExpiresAt.Equal(last.RefreshExpiresAt) {
		t.Fatal("rotation crossed absolute deadline")
	}
	racing := auth.NewBrowser(store, staffSigner{key, func() error {
		return other.Exec("UPDATE auth_sessions SET idle_timeout_ns=0 WHERE id=?", token.SessionID()).Error
	}})
	if r, err := racing.Refresh(ctx, last.RefreshToken, client); !errors.Is(err, auth.ErrBrowserUnauthorized) || r.IssuedTokens() != nil {
		t.Fatalf("stale policy: %v", err)
	}
	update("absolute_expires_at=NULL")
	legacy, err := login.Refresh(ctx, last.RefreshToken, client)
	if err != nil || !legacy.IssuedTokens().RefreshExpiresAt.Equal(last.RefreshExpiresAt) {
		t.Fatalf("legacy fixed session: %v", err)
	}
	update("expires_at=?", time.Now().UTC().Add(-time.Minute))
	if _, err := login.Refresh(ctx, legacy.IssuedTokens().RefreshToken, client); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("expired session: %v", err)
	}
}

// checkProviderAdapters crosses the callback and browser boundaries between independent pools.
func checkProviderAdapters(t *testing.T, name string, db, other *gorm.DB, peer auth.BrowserStore, key *session.AccessTokens) {
	ctx := t.Context()
	var first, second oauthflow.Store = authgorm.New(db).OAuth(), authgorm.New(other).OAuth()
	if name == "postgres" {
		pool, err := other.DB()
		if err != nil {
			t.Fatal(err)
		}
		second = oauthsql.New(authsql.Postgres(pool))
	} else if name == "gorm-postgres" {
		pool, err := db.DB()
		if err != nil {
			t.Fatal(err)
		}
		first = oauthsql.New(authsql.Postgres(pool))
	}
	options := oauthflow.Options{AppID: "support", CallbackURI: func(string) string { return "https://app.example/callback" }, AllowSignup: true, SessionTTL: 2 * time.Hour, SessionIdleTTL: 15 * time.Minute}
	begin, err := oauthflow.New(first, options)
	if err != nil {
		t.Fatal(err)
	}
	finish, err := oauthflow.New(second, options)
	if err != nil {
		t.Fatal(err)
	}
	provider := &transactionProvider{identity: oauth.Identity{Provider: "sql-contract", Subject: "external-1", Email: "external@example.test", Username: "external"}}
	start, err := begin.Begin(ctx, provider, oauthflow.StartInput{})
	if err != nil {
		t.Fatal(err)
	}
	input := oauthflow.CompleteInput{State: start.State, BrowserBinding: start.BrowserBinding, Code: "fixture-code"}
	r, pair, err := finish.CompleteBrowser(ctx, provider, input, key, time.Hour)
	if err != nil || !r.Created || r.Identity.ID <= 0 {
		t.Fatalf("callback: %v", err)
	}
	principal := auth.Principal{AccountID: r.AccountID, SessionID: r.Login.Refresh.SessionID()}
	if links, err := begin.Identities(ctx, principal); err != nil || len(links) != 1 || links[0].ID != r.Identity.ID {
		t.Fatalf("provider links: %v", err)
	}
	browser := auth.NewBrowser(peer, key)
	if _, err := browser.Authenticate(ctx, pair.AccessToken, "", session.Client{}); err != nil {
		t.Fatal(err)
	}
	if _, err := browser.Refresh(ctx, pair.RefreshToken, session.Client{}); err != nil {
		t.Fatal(err)
	}
	if _, err := begin.Complete(ctx, provider, input); !errors.Is(err, oauthflow.ErrState) {
		t.Fatalf("callback replay: %v", err)
	}
}

// checkPendingRefresh ensures a stale signature or delayed session write cannot consume the predecessor.
func checkPendingRefresh(t *testing.T, db, other *gorm.DB, store auth.BrowserStore, key *session.AccessTokens) {
	ctx := t.Context()
	id, in := transactionAccount(t, db, "pending")
	b := auth.NewBrowser(store, key).WithIdleTimeout(time.Hour)
	_, pair, err := b.Login(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseRefreshToken(pair.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	refresh := func(change func() error) {
		t.Helper()
		racing := auth.NewBrowser(store, staffSigner{key, change})
		result, err := racing.Refresh(ctx, pair.RefreshToken, session.Client{})
		if !errors.Is(err, auth.ErrBrowserUnauthorized) || result.IssuedTokens() != nil {
			t.Fatalf("pending refresh: %v", err)
		}
		var digest string
		if err := db.Raw("SELECT refresh_token_hash FROM auth_sessions WHERE id=?", token.SessionID()).Scan(&digest).Error; err != nil || digest != token.Digest() {
			t.Fatalf("predecessor changed: %v", err)
		}
	}
	refresh(func() error {
		return other.Exec("UPDATE users SET username=? WHERE id=?", "renamedpending", id).Error
	})
	expiry := time.Now().UTC().Add(time.Second)
	if err := db.Exec("UPDATE auth_sessions SET expires_at=? WHERE id=?", expiry, token.SessionID()).Error; err != nil {
		t.Fatal(err)
	}
	released := make(chan error, 1)
	refresh(func() error {
		tx := other.Begin()
		if err := tx.Exec("UPDATE auth_sessions SET user_agent='pending' WHERE id=?", token.SessionID()).Error; err != nil {
			tx.Rollback()
			return err
		}
		time.AfterFunc(time.Until(expiry)+50*time.Millisecond, func() { released <- tx.Rollback().Error })
		return nil
	})
	select {
	case err := <-released:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("refresh did not reach the session write")
	}
}

// checkExactCredential requires byte equality even when a Project uses case-insensitive text columns.
func checkExactCredential(t *testing.T, db, other *gorm.DB, store auth.BrowserStore) {
	ctx := t.Context()
	id, in := transactionAccount(t, db, "exact")
	if err := db.Exec("UPDATE users SET password_hash='encoded-A' WHERE id=?", id).Error; err != nil {
		t.Fatal(err)
	}
	err := store.WithinLogin(ctx, func(tx auth.LoginTx) error {
		observed, err := tx.ByLogin(ctx, in.Login)
		if err != nil {
			return err
		}
		if err := other.Exec("UPDATE users SET password_hash='encoded-a' WHERE id=?", id).Error; err != nil {
			return err
		}
		matched, err := tx.CompleteLogin(ctx, observed, time.Now().UTC())
		if matched {
			return errors.New("credential changed after the last read")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

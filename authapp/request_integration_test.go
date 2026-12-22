//go:build integration

package authapp

import (
	"context"
	"net/http"
	"testing"
	"time"

	"goforj.dev/orm"
	"goforj.dev/web"
)

// TestProfileWriteInterval advances request time without sleeping through cache expiry.
func TestProfileWriteInterval(t *testing.T) {
	h, in, _, _ := requestFixture(t, orm.Hooks{})
	ctx := t.Context()
	user, err := h.usersByLogin(ctx, in.Login)
	if err != nil {
		t.Fatal(err)
	}
	start := *user.LastSeenAt
	for i := 1; i <= 12; i++ {
		now := start.Add(time.Duration(i) * lastSeenWriteInterval / 4)
		profile, err := h.requestProfile(ctx, user.ID, now, false)
		if err != nil || !profile.LastSeenAt.Equal(now) {
			t.Fatalf("request %d: %v", i, err)
		}
		stored, err := h.db.Query[User]().ByID(ctx, user.ID)
		if err != nil {
			t.Fatal(err)
		}
		want := start.Add(time.Duration(i/4) * lastSeenWriteInterval)
		if !stored.LastSeenAt.Equal(want) {
			t.Fatalf("request %d stored %v, want %v", i, stored.LastSeenAt, want)
		}
	}
}

// TestRequestReads checks that an ordinary request uses one primary read
// and only loads the profile separately after cache eviction.
func TestRequestReads(t *testing.T) {
	var ops int
	h, _, pair, _ := requestFixture(t, orm.Hooks{Observe: func(orm.Event, time.Duration, error) { ops++ }})
	for _, want := range []int{1, 2, 1} {
		r, _ := h.newContext(http.MethodGet, "/auth/me", nil, requestCookies(pair), nil)
		ops = 0
		user, err := h.AuthenticateRequest(r)
		if err != nil || ops != want {
			t.Fatalf("got %d operations, want %d: %v", ops, want, err)
		}
		if want == 1 {
			if err := h.cache.Delete(t.Context(), cacheUserProfileKey(user.ID)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestRequestOutage distinguishes unavailable storage from an expired session.
func TestRequestOutage(t *testing.T) {
	h, _, pair, pool := requestFixture(t, orm.Hooks{})
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
	protected := h.RequireAuth(func(web.Context) error { t.Fatal("unexpected handler invocation"); return nil })
	for _, tc := range []struct {
		method, path string
		handler      web.Handler
	}{
		{http.MethodGet, "/auth/me", protected},
		{http.MethodPost, "/auth/refresh", h.controller.Refresh},
	} {
		rec := h.doJSON(tc.method, tc.path, nil, tc.handler, nil, requestCookies(pair))
		if rec.Code != http.StatusInternalServerError || h.decodeJSON(rec)["error"] != "authentication unavailable" || len(rec.Result().Cookies()) != 0 {
			t.Fatalf("%s returned unexpected response %d", tc.path, rec.Code)
		}
	}
	if _, err := h.requestProfile(context.Background(), 1, time.Now(), true); err == nil {
		t.Fatal("profile write error was lost")
	}
}

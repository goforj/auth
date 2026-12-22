//go:build integration

package authapp

import (
	"database/sql"
	"net/http"
	"testing"
	"time"

	"goforj.dev/orm"
)

// requestFixture creates one account for the measured path outside the timed loop.
func requestFixture(t testing.TB, hooks orm.Hooks) (authIntegrationHarness, AuthenticateInput, SessionTokens, *sql.DB) {
	t.Helper()
	svc, pool := fixtureService(t, true, hooks)
	h := authIntegrationHarness{service: svc, Service: svc, controller: NewController(svc)}
	in := AuthenticateInput{Login: "reader", Password: "Local-example-42!"}
	h.createUser(t, authIntegrationUserInput{
		Username: in.Login,
		Email:    "reader@example.test",
		Password: in.Password,
		Active:   true,
	})
	_, pair, err := svc.Authenticate(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	return h, in, pair, pool
}

// requestCookies builds the browser input for a single request.
func requestCookies(pair SessionTokens) []*http.Cookie {
	return []*http.Cookie{
		{Name: AccessCookieName, Value: pair.AccessToken},
		{Name: RefreshCookieName, Value: pair.RefreshToken},
	}
}

// BenchmarkRequest separates profile-cache costs from login and renewal.
func BenchmarkRequest(b *testing.B) {
	for _, flow := range []string{"warm", "cold", "refresh", "login"} {
		b.Run(flow, func(b *testing.B) {
			var operations int
			h, in, pair, _ := requestFixture(b, orm.Hooks{Observe: func(orm.Event, time.Duration, error) { operations++ }})
			ctx := b.Context()
			user, err := h.usersByLogin(ctx, in.Login)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			operations = 0
			for b.Loop() {
				var err error
				switch flow {
				case "login":
					_, _, err = h.Authenticate(ctx, in)
				case "refresh":
					r, _ := h.newContext(http.MethodPost, "/auth/refresh", nil, requestCookies(pair), nil)
					_, pair, err = h.RefreshSession(r)
				default:
					if flow == "cold" {
						b.StopTimer()
						if err := h.cache.Delete(ctx, cacheUserProfileKey(user.ID)); err != nil {
							b.Fatal(err)
						}
						b.StartTimer()
					}
					r, _ := h.newContext(http.MethodGet, "/auth/me", nil, requestCookies(pair), nil)
					_, err = h.AuthenticateRequest(r)
				}
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(operations)/float64(b.N), "orm-ops/op")
		})
	}
}

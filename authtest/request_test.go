package authtest_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authtest"
)

// TestActingAs keeps guest and authenticated requests independent while retaining cancellation.
func TestActingAs(t *testing.T) {
	guest := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/me", nil)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := auth.FromContext(r.Context())
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if p.AccountID != 42 || p.SessionID == "" || r.Context().Done() != guest.Context().Done() {
			t.Fatal("unexpected principal or request context")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	for request, status := range map[*http.Request]int{authtest.ActingAs(guest, 42): http.StatusNoContent, guest: http.StatusUnauthorized} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != status {
			t.Fatalf("got status %d, want %d", response.Code, status)
		}
	}
}

// TestActingAsInvalidID catches uninitialized fixtures instead of silently testing as a guest.
func TestActingAsInvalidID(t *testing.T) {
	for _, id := range []int64{0, -1} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("accepted account ID %d", id)
				}
			}()
			authtest.ActingAs(httptest.NewRequest(http.MethodGet, "/", nil), id)
		}()
	}
}

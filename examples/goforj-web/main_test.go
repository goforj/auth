package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/goforj/web"
)

// TestDirectPeer keeps forwarded headers from overriding the client on a direct connection.
func TestDirectPeer(t *testing.T) {
	server := directServer()
	server.Router().GET("/client", func(c web.Context) error {
		if directClient(c.Request()).IPAddress != c.RealIP() {
			t.Fatal("login and middleware resolved different peers")
		}
		return c.Text(http.StatusOK, c.RealIP())
	})
	r := httptest.NewRequest(http.MethodGet, "https://app.example.test/client", nil)
	r.RemoteAddr = "192.0.2.20:443"
	r.Header.Set("X-Forwarded-For", "192.0.2.100")
	r.Header.Set("X-Real-IP", "192.0.2.101")
	w := httptest.NewRecorder()
	server.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != "192.0.2.20" {
		t.Fatalf("unexpected peer %q", w.Body.String())
	}
}

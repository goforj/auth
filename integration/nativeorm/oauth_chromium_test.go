package nativeorm

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"testing"
	"time"
)

// TestOAuthChromium exercises cross-site cookie rules that Go's cookie jar
// does not implement. Set AUTH_TEST_CHROMIUM to a Chrome or Chromium binary.
func TestOAuthChromium(t *testing.T) {
	binary := os.Getenv("AUTH_TEST_CHROMIUM")
	if binary == "" {
		t.Skip("set AUTH_TEST_CHROMIUM to run the browser check")
	}
	site := oauthSite(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dom, err := exec.CommandContext(ctx, binary,
		"--headless",
		"--no-first-run",
		"--disable-background-networking",
		"--user-data-dir="+t.TempDir(),
		"--dump-dom", site+"/start",
	).Output()
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`<body>[1-9][0-9]*</body>`).Match(dom) {
		t.Fatal("Chromium did not reach the authenticated account page")
	}
}

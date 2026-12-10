package examples_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestPrograms verifies the published examples using their checked-in expected output.
func TestPrograms(t *testing.T) {
	programs, err := filepath.Glob("*/main.go")
	if err != nil || len(programs) == 0 {
		t.Fatalf("discover examples: %v", err)
	}
	for _, path := range programs {
		dir := filepath.Dir(path)
		t.Run(dir, func(t *testing.T) {
			want, err := os.ReadFile(filepath.Join(dir, "output.txt"))
			if err != nil {
				t.Fatal(err)
			}
			args := []string{"run"}
			if raceEnabled {
				args = append(args, "-race")
			}
			if os.Getenv("GOCOVERDIR") != "" {
				args = append(args, "-cover", "-coverpkg=github.com/goforj/auth/session/...")
			}
			args = append(args, ".")
			cmd := exec.Command("go", args...)
			cmd.Dir = dir
			var diagnostics bytes.Buffer
			cmd.Stderr = &diagnostics
			got, err := cmd.Output()
			if err != nil {
				t.Fatalf("run example: %v\n%s", err, diagnostics.String())
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("example output differs\ngot: %s\nwant: %s", strings.TrimSpace(string(got)), strings.TrimSpace(string(want)))
			}
		})
	}
}

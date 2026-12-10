//go:build integration

package auth

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestCompiledAccountWorkflow shares the suite's disposable database with the deployed App entry points.
func TestCompiledAccountWorkflow(t *testing.T) {
	newAuthIntegrationHarness(t)
	project, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", os.Getenv("AUTH_CONTRACT_SCRIPT"), project)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("operator and HTTP workflow: %v\n%s", err, output)
	}
}

//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPerformCloneRecover_clearsRegistrationAndMachineID(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "arxont.env")
	if err := os.WriteFile(envPath, []byte("ARXONT_TOKEN=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARXONT_ENV_FILE", envPath)
	regPath := agentRegistrationStatePath()
	if err := os.WriteFile(regPath, []byte(`{"hardware_id":"MID-deadbeef","host_id":1,"registered_at":"2026-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	midPath := filepath.Join(dir, "machine-id")
	machineIDPathForTest = midPath
	t.Cleanup(func() { machineIDPathForTest = "" })
	if err := os.WriteFile(midPath, []byte("dea3ce1015ec4ea3b38d2547b59c50cc\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res := performCloneRecover(false)
	if res.Error != "" {
		t.Fatalf("recover: %s steps=%v", res.Error, res.Steps)
	}
	if _, err := os.Stat(regPath); !os.IsNotExist(err) {
		t.Fatalf("registration.json should be removed: %v", err)
	}
	got := strings.TrimSpace(readFileString(t, midPath))
	if got == "dea3ce1015ec4ea3b38d2547b59c50cc" || len(got) < 16 {
		t.Fatalf("machine-id should be regenerated, got %q", got)
	}
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

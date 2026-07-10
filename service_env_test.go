package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteManagedEnvForServiceInstall(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "env")
	t.Setenv("ARXONT_ENV_FILE", envPath)

	if err := writeManagedEnvForServiceInstall("tok-abc", "https://api.example.com/api/v1/agent/ingest"); err != nil {
		t.Fatalf("writeManagedEnvForServiceInstall: %v", err)
	}
	data, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("read env: %v", err)
	}
	content := string(data)
	for _, want := range []string{
		"ARXONT_TOKEN=tok-abc",
		"ARXONT_INGEST_URL=https://api.example.com/api/v1/agent/ingest",
		"ARXONT_ENV_FILE=" + envPath,
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("env content missing %q:\n%s", want, content)
		}
	}
	info, err := os.Stat(envPath)
	if err != nil {
		t.Fatalf("stat env: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("perm = %o, want 0600", info.Mode().Perm())
	}
}

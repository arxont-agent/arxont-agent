package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestResolveAPIToken_FromEnvVarDirect(t *testing.T) {
	authTestSkipManagedEnv(t)
	t.Setenv("ARXONT_TOKEN", " ARX-DIRECT-TOKEN ")
	t.Setenv("ARXONT_KEY", "")
	got, err := resolveAPIToken("")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(got) != "ARX-DIRECT-TOKEN" {
		t.Fatalf("got %q", got)
	}
}

func TestResolveAPIToken_FromEnvVarARXONTKey(t *testing.T) {
	authTestSkipManagedEnv(t)
	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_KEY", " ARX-LEGACY-KEY ")
	got, err := resolveAPIToken("")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(got) != "ARX-LEGACY-KEY" {
		t.Fatalf("got %q", got)
	}
}

func TestResolveAPIToken_EnvFileOverrideArg(t *testing.T) {
	authTestSkipManagedEnv(t)
	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_KEY", "")
	p := filepath.Join(t.TempDir(), "override.env")
	if err := os.WriteFile(p, []byte("ARXONT_TOKEN=from-override-arg\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := resolveAPIToken(p)
	if err != nil || strings.TrimSpace(got) != "from-override-arg" {
		t.Fatalf("got %q err=%v", got, err)
	}
}

func TestResolveAPIToken_NoCLIFallback(t *testing.T) {
	authTestSkipManagedEnv(t)
	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_KEY", "")
	// Aunque el proceso tenga flags en os.Args, resolveAPIToken no los consulta.
	oldArgs := os.Args
	t.Cleanup(func() { os.Args = oldArgs })
	os.Args = []string{"arxont-agent", "--token", "must-not-be-used"}
	_, err := resolveAPIToken("")
	if err == nil {
		t.Fatal("expected error when token only in CLI args")
	}
}

func TestResolveAPIToken_ErrorWhenUnset(t *testing.T) {
	authTestSkipManagedEnv(t)
	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_KEY", "")
	_, err := resolveAPIToken("")
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestResolveAPIToken_DotEnvFile(t *testing.T) {
	authTestSkipManagedEnv(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("ARXONT_TOKEN=from-dotenv\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_KEY", "")
	got, err := resolveAPIToken("")
	if err != nil || strings.TrimSpace(got) != "from-dotenv" {
		t.Fatalf("got %q err=%v", got, err)
	}
}

func TestResolveAPIToken_EnvFileOverrideARXONTKey(t *testing.T) {
	authTestSkipManagedEnv(t)
	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_KEY", "")
	p := filepath.Join(t.TempDir(), "override-key.env")
	if err := os.WriteFile(p, []byte("ARXONT_KEY=from-override-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := resolveAPIToken(p)
	if err != nil || strings.TrimSpace(got) != "from-override-key" {
		t.Fatalf("got %q err=%v", got, err)
	}
}

func TestResolveAPIToken_ManagedEnvARXONTKey(t *testing.T) {
	authTestSkipManagedEnv(t)
	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_KEY", "")
	p := filepath.Join(t.TempDir(), "managed.env")
	if err := os.WriteFile(p, []byte("ARXONT_KEY=from-managed-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARXONT_ENV_FILE", p)
	got, err := resolveAPIToken("")
	if err != nil || strings.TrimSpace(got) != "from-managed-key" {
		t.Fatalf("got %q err=%v", got, err)
	}
}

func TestResolveAPIToken_DotEnvARXONTKey(t *testing.T) {
	authTestSkipManagedEnv(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("ARXONT_KEY=from-dotenv-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_KEY", "")
	got, err := resolveAPIToken("")
	if err != nil || strings.TrimSpace(got) != "from-dotenv-key" {
		t.Fatalf("got %q err=%v", got, err)
	}
}

func TestResolveAPIToken_EnvFileOverrideReadError(t *testing.T) {
	authTestSkipManagedEnv(t)
	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_KEY", "")
	// Directorio, no fichero: readEnvValueFromFile devuelve error distinto de ErrNotExist.
	p := t.TempDir()
	_, err := resolveAPIToken(p)
	if err == nil {
		t.Fatal("expected error when override path is not a readable env file")
	}
}

func TestUpdateTokenInEnvFile_ReplaceExistingLine(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.env")
	if err := os.WriteFile(p, []byte("ARXONT_TOKEN=old\nOTHER=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UpdateTokenInEnvFile(p, "new-perm-token"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "ARXONT_TOKEN=new-perm-token") || strings.Contains(string(b), "old") {
		t.Fatalf("bad content: %s", string(b))
	}
}

func TestUpdateTokenInEnvFile_CreateFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fresh.env")
	if err := UpdateTokenInEnvFile(p, "first-token"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "ARXONT_TOKEN=first-token") {
		t.Fatalf("%s", string(b))
	}
}

func TestUpdateTokenInEnvFile_ErrEmptyPath(t *testing.T) {
	err := UpdateTokenInEnvFile("  ", "x")
	if err == nil || !strings.Contains(err.Error(), "vacío") {
		t.Fatalf("unexpected err=%v", err)
	}
}

func TestPostJSONWithRetry_RecoversAfter503(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/ingest" {
			http.NotFound(w, r)
			return
		}
		c := n.Add(1)
		if c == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"ok","inserted":true}`))
	}))
	defer srv.Close()

	status, _, err := postJSONWithRetry(context.Background(), srv.URL+"/api/ingest", "test-key", []byte(`{"uuid":"x"}`), "req-1")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusCreated {
		t.Fatalf("want 201 got %d", status)
	}
}

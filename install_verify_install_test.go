package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRunInstallVerifyCLI_registerWithoutPrimaryFails(t *testing.T) {
	dir := t.TempDir()
	envPath := dir + "/env"
	if err := os.WriteFile(envPath, []byte("ARXONT_TOKEN=enroll-only\nARXONT_API_URL=http://127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARXONT_ENV_FILE", envPath)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/register") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"host_id":42,"registered":true}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	prev := httpClient
	httpClient = srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	code := runInstallVerifyCLI(installVerifyCLIConfig{
		envFileFlag:   envPath,
		apiURLFlag:    srv.URL,
		allowInsecure: true,
		interval:      2 * time.Second,
		retryDelay:    2 * time.Second,
		timeout:       15 * time.Second,
	})
	if code != 1 {
		t.Fatalf("expected exit 1 when register OK without org_api_key, got %d", code)
	}
}

func TestRunInstallVerifyCLI_successAfterPrimaryPersisted(t *testing.T) {
	dir := t.TempDir()
	envPath := dir + "/env"
	const primary = "ARX-PRIMARY-INSTALL-VERIFY-001"
	if err := os.WriteFile(envPath, []byte("ARXONT_TOKEN=enroll-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARXONT_ENV_FILE", envPath)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"org_api_key":%q,"host_id":42,"registered":true}`, primary)
		default:
			if strings.TrimSpace(r.Header.Get("X-Arxont-Key")) != primary {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"status":"ok","inserted":true}`)
		}
	}))
	defer srv.Close()

	prev := httpClient
	httpClient = srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	code := runInstallVerifyCLI(installVerifyCLIConfig{
		envFileFlag:   envPath,
		apiURLFlag:    srv.URL,
		allowInsecure: true,
		interval:      2 * time.Second,
		retryDelay:    2 * time.Second,
		timeout:       15 * time.Second,
	})
	if code != 0 {
		t.Fatalf("expected exit 0 after primary ingest, got %d", code)
	}
	content, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "ARXONT_TOKEN="+primary) {
		t.Fatalf("env must persist primary token, got %q", string(content))
	}
}

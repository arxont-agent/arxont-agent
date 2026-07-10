package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWindowsServiceUsesEnvNotCLIToken(t *testing.T) {
	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_KEY", "")

	tmpDir := t.TempDir()
	envPath := filepath.Join(tmpDir, "agent.env")
	if err := os.WriteFile(envPath, []byte("ARXONT_TOKEN=ARX-ENV-FILE-TOKEN\n"), 0o600); err != nil {
		t.Fatalf("write env file: %v", err)
	}
	t.Setenv("ARXONT_ENV_FILE", envPath)

	got, err := resolveAPIToken("")
	if err != nil {
		t.Fatalf("resolveAPIToken error: %v", err)
	}
	if got != "ARX-ENV-FILE-TOKEN" {
		t.Fatalf("expected token from env file, got=%q", got)
	}
}

func TestRotationAgentSurvivesEnrollmentRotation(t *testing.T) {
	const (
		enrollmentToken = "ARX-ENROLL-1111"
		permanentToken  = "ARX-PERM-9999"
	)
	tmpDir := t.TempDir()
	envPath := filepath.Join(tmpDir, "agent.env")
	if err := os.WriteFile(envPath, []byte("ARXONT_TOKEN="+enrollmentToken+"\n"), 0o600); err != nil {
		t.Fatalf("write env: %v", err)
	}
	t.Setenv("ARXONT_ENV_FILE", envPath)
	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_KEY", "")

	resolvedToken, err := resolveAPIToken(envPath)
	if err != nil {
		t.Fatalf("resolveAPIToken: %v", err)
	}
	if resolvedToken != enrollmentToken {
		t.Fatalf("expected enrollment token from env, got=%q", resolvedToken)
	}
	tokenMgr := newAgentTokenManager(resolvedToken)

	var (
		mu             sync.Mutex
		rotated        bool
		registerCalled bool
		ingestCalls    int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/hosts/register":
			gotKey := strings.TrimSpace(r.Header.Get("X-Arxont-Key"))
			if gotKey != enrollmentToken {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			mu.Lock()
			registerCalled = true
			rotated = true // simula rotación inmediatamente después del registro
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"host_id":      1,
				"server_id":    "srv-1",
				"registered":   true,
				"org_api_key":  permanentToken,
				"hardware_id":  "hw-1",
				"organization": 10,
			})
			return
		case "/api/ingest":
			mu.Lock()
			rot := rotated
			ingestCalls++
			mu.Unlock()
			gotKey := strings.TrimSpace(r.Header.Get("X-Arxont-Key"))
			if rot && gotKey != permanentToken {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":   "ok",
				"inserted": true,
			})
			return
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	snap := Snapshot{
		UUID:                   "test-rotation-uuid",
		CapturedAt:             time.Now().UTC(),
		HardwareID:             "hw-1",
		ServerID:               "srv-1",
		OS:                     "windows",
		Architecture:           "amd64",
		CPUModel:               "cpu-x",
		HardwareVendor:         "vendor-x",
		CPUUsagePercent:        10,
		RAMUsedBytes:           1024,
		RAMTotalBytes:          2048,
		ProcessesList:          []ProcessTelemetry{},
		EbpfAvailable:          false,
		AgentVersion:           "test",
		Status:                 "running",
		CaptureIntervalSeconds: 5,
	}

	reg := registerHost(context.Background(), srv.URL+"/api/ingest", tokenMgr.currentToken(), snap)
	if reg.Err != nil {
		t.Fatalf("registerHost failed status=%d err=%v", reg.StatusCode, reg.Err)
	}
	if strings.TrimSpace(reg.OrgAPIKey) == "" {
		t.Fatalf("register response must include org_api_key")
	}
	if reg.OrgAPIKey != permanentToken {
		t.Fatalf("unexpected org_api_key got=%q", reg.OrgAPIKey)
	}
	if err := tokenMgr.setTokenAndPersist(reg.OrgAPIKey); err != nil {
		t.Fatalf("persist permanent token: %v", err)
	}
	content, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("read env after rotation: %v", err)
	}
	if !strings.Contains(string(content), "ARXONT_TOKEN="+permanentToken) {
		t.Fatalf(".env must contain permanent token, got=%q", string(content))
	}
	if strings.Contains(string(content), "ARXONT_TOKEN="+enrollmentToken) {
		t.Fatalf(".env must not keep enrollment token after registration")
	}

	ingestStatus, _, ingestErr := sendSnapshot(context.Background(), srv.URL+"/api/ingest", tokenMgr.currentToken(), snap)
	if ingestErr != nil {
		t.Fatalf("next ingest should succeed after rotation status=%d err=%v", ingestStatus, ingestErr)
	}
	if ingestStatus != http.StatusCreated {
		t.Fatalf("expected 201 after rotation, got=%d", ingestStatus)
	}

	mu.Lock()
	defer mu.Unlock()
	if !registerCalled {
		t.Fatalf("register endpoint was not called")
	}
	if ingestCalls < 1 {
		t.Fatalf("expected at least one ingest call")
	}
}

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestHardwareIDDuplicateOnReinstall verifica que un segundo registro con el mismo server_id
// (reinstalación; hardware_id puede cambiar) no provoca 500 por clave única en BD.
func TestHardwareIDDuplicateOnReinstall(t *testing.T) {
	const enrollKey = "ARX-ENROLL-REINSTALL-KEY"
	var registerCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/hosts/register" {
			http.NotFound(w, r)
			return
		}
		got := strings.TrimSpace(r.Header.Get("X-Arxont-Key"))
		if got != enrollKey {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var body struct {
			HardwareID string `json:"hardware_id"`
			ServerID   string `json:"server_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		registerCalls.Add(1)
		permanent := "ARX-PERM-AFTER-REG-KEY01"
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"host_id":      registerCalls.Load(),
			"server_id":    body.ServerID,
			"registered":   true,
			"org_api_key":  permanent,
			"hardware_id":  body.HardwareID,
			"organization": 1,
		})
	}))
	defer srv.Close()

	ingestURL := srv.URL + "/api/ingest"
	snap := func(hw string) Snapshot {
		return Snapshot{
			UUID:                   "uid-" + hw + "-1",
			CapturedAt:             time.Now().UTC(),
			HardwareID:             hw,
			ServerID:               "same-srv-1",
			OS:                     "linux",
			Architecture:           "amd64",
			CPUModel:               "c",
			HardwareVendor:         "v",
			CPUUsagePercent:        1,
			RAMUsedBytes:           1,
			RAMTotalBytes:          2,
			ProcessesList:          []ProcessTelemetry{},
			EbpfAvailable:          false,
			AgentVersion:           "rt",
			Status:                 "running",
			CaptureIntervalSeconds: 30,
		}
	}

	reg1 := registerHost(context.Background(), ingestURL, enrollKey, snap("MID-REINS-A"))
	if reg1.Err != nil || reg1.StatusCode != http.StatusOK {
		t.Fatalf("first register: status=%d err=%v", reg1.StatusCode, reg1.Err)
	}
	reg2 := registerHost(context.Background(), ingestURL, enrollKey, snap("MID-REINS-B"))
	if reg2.Err != nil || reg2.StatusCode != http.StatusOK {
		t.Fatalf("second register (reinstall): status=%d err=%v — debe ser upsert, no 500", reg2.StatusCode, reg2.Err)
	}
	if registerCalls.Load() != 2 {
		t.Fatalf("expected 2 register calls, got %d", registerCalls.Load())
	}
}

// TestAgentTokenPersistsAfterReinstall simula reinicio de proceso: tras registro, el token
// permanente se lee otra vez desde el env file como en arranque en frío.
func TestAgentTokenPersistsAfterReinstall(t *testing.T) {
	const enrollToken = "ARX-ENROLL-PERSIST-01"
	const permToken = "ARX-PERM-PERSIST-9999"

	tmpDir := t.TempDir()
	envPath := filepath.Join(tmpDir, "agent.env")
	if err := os.WriteFile(envPath, []byte("ARXONT_TOKEN="+enrollToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARXONT_ENV_FILE", envPath)
	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_KEY", "")

	tok1, err := resolveAPIToken(envPath)
	if err != nil || tok1 != enrollToken {
		t.Fatalf("resolveAPIToken: %v got=%q", err, tok1)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/hosts/register" {
			http.NotFound(w, r)
			return
		}
		if strings.TrimSpace(r.Header.Get("X-Arxont-Key")) != enrollToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"host_id": 1, "server_id": "srv-9", "registered": true,
			"org_api_key": permToken, "hardware_id": "MID-P9", "organization": 1,
		})
	}))
	defer srv.Close()

	mgr := newAgentTokenManager(tok1)
	snap := Snapshot{
		UUID: "persist-uuid", CapturedAt: time.Now().UTC(), HardwareID: "MID-P9",
		ServerID: "srv-9", OS: "linux", Architecture: "amd64",
		CPUModel: "c", HardwareVendor: "v", CPUUsagePercent: 1,
		RAMUsedBytes: 1, RAMTotalBytes: 2,
		ProcessesList:          []ProcessTelemetry{},
		EbpfAvailable:          false, AgentVersion: "t", Status: "running", CaptureIntervalSeconds: 30,
	}
	reg := registerHost(context.Background(), srv.URL+"/api/ingest", mgr.currentToken(), snap)
	if reg.Err != nil || reg.StatusCode != http.StatusOK || reg.OrgAPIKey != permToken {
		t.Fatalf("register: st=%d key=%q err=%v", reg.StatusCode, reg.OrgAPIKey, reg.Err)
	}
	if err := mgr.setTokenAndPersist(reg.OrgAPIKey); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), permToken) || strings.Contains(string(content), enrollToken) {
		t.Fatalf("env debe tener token permanente, no enrollment: %s", string(content))
	}

	// Simula nuevo proceso: nuevo token manager leyendo solo el archivo.
	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_KEY", "")
	tokCold, err := resolveAPIToken(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if tokCold != permToken {
		t.Fatalf("tras reinicio lógico token=%q want %q", tokCold, permToken)
	}
}

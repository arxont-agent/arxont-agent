package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v3/process"
)

func TestInventoryMergesEphemeralItems(t *testing.T) {
	_ = TakeEphemeralProcessesForInventory()
	path := filepath.Join(t.TempDir(), "ephemeral-test-bin")
	if err := os.WriteFile(path, []byte("ephemeral-fixture"), 0755); err != nil {
		t.Fatal(err)
	}
	RecordEphemeralProcess(424242, "ephemeral-worker", path, time.Now().UTC())
	t.Cleanup(func() { _ = TakeEphemeralProcessesForInventory() })

	var captured AgentSecurityInventoryPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/security-inventory" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &captured); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	deps := securityInventoryDeps{
		ingestURL:  srv.URL + "/api/ingest",
		tokenMgr:   newAgentTokenManager("inventory-test-key"),
		hardwareID: "hw-ephemeral-merge",
	}
	runSecurityInventoryOnce(context.Background(), deps)

	found := false
	for _, p := range captured.Processes {
		if p.ExecutablePath == path && p.Name == "ephemeral-worker" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("ephemeral process not in payload: %+v", captured.Processes)
	}
}

func TestInventorySkipsEmptyPath(t *testing.T) {
	t.Parallel()
	items := mergeInventoryItem(nil, ProcessInventoryItem{
		Name:           "no-path",
		ExecutablePath: "",
		ExecutableHash: "abc",
	})
	if len(items) != 0 {
		t.Fatalf("empty path must be skipped, got %d items", len(items))
	}
	if inventoryItemValid(ProcessInventoryItem{Name: "x", ExecutablePath: ""}) {
		t.Fatal("inventoryItemValid must reject empty path")
	}
	proc, err := process.NewProcess(999999999)
	if err != nil {
		t.Skip("cannot allocate process handle for skip-empty-path test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, ok := processToInventoryItem(ctx, proc); ok {
		t.Fatal("process without executable path must be skipped")
	}
}

func TestEphemeralUnknownPathMergedIntoInventory(t *testing.T) {
	_ = TakeEphemeralProcessesForInventory()
	RecordEphemeralProcess(888001, "flash-worker", "[unknown]", time.Now().UTC())
	t.Cleanup(func() { _ = TakeEphemeralProcessesForInventory() })

	item := ephemeralToInventoryItem(EphemeralProcess{
		Name: "flash-worker", PID: 888001, Path: "[unknown]", StartedAt: time.Now().UTC(),
	})
	if !inventoryItemValid(item) {
		t.Fatalf("inventoryItemValid rejected ephemeral item: %+v", item)
	}
	wantPath := "ephemeral:pid:888001"
	if item.ExecutablePath != wantPath {
		t.Fatalf("ExecutablePath=%q want %q", item.ExecutablePath, wantPath)
	}
	if item.ExecutableHash != executableHashUnknown || item.Sha256Hash != executableHashUnknown {
		t.Fatalf("hashes=%q/%q want unknown", item.ExecutableHash, item.Sha256Hash)
	}

	items := mergeInventoryItem(nil, item)
	if len(items) != 1 {
		t.Fatalf("merge len=%d want 1", len(items))
	}

	var captured AgentSecurityInventoryPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/security-inventory" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &captured)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	deps := securityInventoryDeps{
		ingestURL:  srv.URL + "/api/ingest",
		tokenMgr:   newAgentTokenManager("inventory-test-key"),
		hardwareID: "hw-ephemeral-unknown",
	}
	runSecurityInventoryOnce(context.Background(), deps)

	found := false
	for _, p := range captured.Processes {
		if p.ExecutablePath == wantPath && p.Name == "flash-worker" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("ephemeral unknown-path not in payload: %+v", captured.Processes)
	}
}

func TestInventoryHTTPEndpoint(t *testing.T) {
	t.Parallel()
	const apiKey = "test-inventory-key"
	var gotPath, gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotKey = strings.TrimSpace(r.Header.Get("X-Arxont-Key"))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	payload := AgentSecurityInventoryPayload{
		HardwareID: "hw-http-test",
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
		Processes: []ProcessInventoryItem{{
			Name:           "fixture",
			ExecutablePath: "/bin/true",
			ExecutableHash: "unknown",
			Sha256Hash:     "unknown",
		}},
	}
	if _, err := sendSecurityInventory(context.Background(), srv.URL+"/api/ingest", apiKey, payload); err != nil {
		t.Fatalf("sendSecurityInventory: %v", err)
	}
	if gotPath != "/api/v1/agent/security-inventory" {
		t.Fatalf("path=%q want /api/v1/agent/security-inventory", gotPath)
	}
	if gotKey != apiKey {
		t.Fatalf("X-Arxont-Key=%q want %q", gotKey, apiKey)
	}
}

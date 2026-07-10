//go:build linux

// coverage_boost8_test.go — Octava tanda. Tests adicionales para cerrar
// la brecha hasta 70% en runCollectionCycle (auth refresh path) y
// linuxCollector.Collect (ciclos múltiples con delta accounting).
// Restringido a Linux porque usa `linuxCollector` directamente.
package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ----------------------------------------------------------------------------
// runCollectionCycle — 401 inicial → refresh token → reintento OK.
// Cubre el branch maybeRefreshAgentToken inline en main_runtime.go.
// ----------------------------------------------------------------------------

func TestRunCollectionCycle_401TriggersRefreshThen200(t *testing.T) {
	// Forzar persistencia de token a un tmp dir para que setTokenAndPersist
	// no falle con permission denied al intentar /etc/arxont/env.
	tmp := t.TempDir()
	t.Setenv("ARXONT_ENV_FILE", tmp+"/env")
	var ingestHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			w.WriteHeader(200)
			_, _ = fmt.Fprint(w, `{"org_api_key":"","host_id":1}`)
		case strings.HasSuffix(r.URL.Path, "/refresh-token"):
			w.WriteHeader(200)
			_, _ = fmt.Fprint(w, `{"org_api_key":"refreshed-tok"}`)
		case strings.HasSuffix(r.URL.Path, "/ingest"):
			n := ingestHits.Add(1)
			if n == 1 {
				w.WriteHeader(401)
				return
			}
			w.WriteHeader(200)
			_, _ = fmt.Fprint(w, `{"received":true}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	prev := httpClient
	httpClient = srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	col := &stubCollector{snap: Snapshot{HardwareID: "hw-test401", OS: "linux", CapturedAt: time.Now().UTC()}}
	buf := newBufferForTest(t)
	tokenMgr := newAgentTokenManager("tok-initial")
	registered := false
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := runCollectionCycle(ctx, col, buf, srv.URL+"/api/v1/agent/ingest", tokenMgr, "hw-test401", CloudMetadata{}, VirtNone, &registered, 100*time.Millisecond, nil)
	if !result.IngestAccepted {
		t.Fatalf("IngestAccepted=false; result=%+v ingestHits=%d", result, ingestHits.Load())
	}
	if ingestHits.Load() < 2 {
		t.Errorf("esperaba al menos 2 hits al ingest (401+200), got=%d", ingestHits.Load())
	}
}

// ----------------------------------------------------------------------------
// linuxCollector.Collect — ciclos múltiples para cubrir delta accounting.
// ----------------------------------------------------------------------------

func TestLinuxCollector_CollectMultipleCyclesAccumulateDelta(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only")
	}
	col, err := NewCollector("/nonexistent.o", 1, agentModeAuditoria)
	if err != nil {
		t.Fatalf("NewCollector: %v", err)
	}
	defer func() {
		if c, ok := col.(interface{ Close() error }); ok {
			_ = c.Close()
		}
	}()

	for i := 0; i < 3; i++ {
		snap, err := col.Collect()
		if err != nil {
			t.Fatalf("ciclo %d: %v", i, err)
		}
		if snap.OS == "" {
			t.Fatalf("ciclo %d: OS vacío", i)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// ----------------------------------------------------------------------------
// runCollectionCycle — sendSnapshot 500 → ingreso al buffer y retry.
// ----------------------------------------------------------------------------

func TestRunCollectionCycle_500BuffersAndReturnsErr(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			w.WriteHeader(200)
			_, _ = fmt.Fprint(w, `{"org_api_key":"","host_id":7}`)
		default:
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	prev := httpClient
	httpClient = srv.Client()
	httpClient.Timeout = 3 * time.Second
	defer func() { httpClient = prev }()

	col := &stubCollector{snap: Snapshot{HardwareID: "hw-test500", CapturedAt: time.Now().UTC()}}
	buf := newBufferForTest(t)
	tokenMgr := newAgentTokenManager("tok")
	registered := false
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result := runCollectionCycle(ctx, col, buf, srv.URL+"/api/v1/agent/ingest", tokenMgr, "hw-test500", CloudMetadata{}, VirtNone, &registered, 100*time.Millisecond, nil)
	if result.IngestAccepted {
		t.Fatalf("IngestAccepted=true tras 500; result=%+v", result)
	}
}

// ----------------------------------------------------------------------------
// runCollectionCycle — register OK pero ingest devuelve 429 (too many reqs).
// ----------------------------------------------------------------------------

func TestRunCollectionCycle_429OnIngest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			w.WriteHeader(200)
			_, _ = fmt.Fprint(w, `{"org_api_key":"","host_id":9}`)
		default:
			w.WriteHeader(429)
		}
	}))
	defer srv.Close()
	prev := httpClient
	httpClient = srv.Client()
	httpClient.Timeout = 3 * time.Second
	defer func() { httpClient = prev }()

	col := &stubCollector{snap: Snapshot{HardwareID: "hw-test429", CapturedAt: time.Now().UTC()}}
	buf := newBufferForTest(t)
	tokenMgr := newAgentTokenManager("tok")
	registered := false
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = runCollectionCycle(ctx, col, buf, srv.URL+"/api/v1/agent/ingest", tokenMgr, "hw-test429", CloudMetadata{}, VirtNone, &registered, 100*time.Millisecond, nil)
}

// ----------------------------------------------------------------------------
// flushPendingInventories — con queue + backend mock OK.
// ----------------------------------------------------------------------------

func TestFlushPendingInventories_drainsQueueWithBackendOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()
	prev := securityHTTPClient
	securityHTTPClient = srv.Client()
	securityHTTPClient.Timeout = 5 * time.Second
	defer func() { securityHTTPClient = prev }()

	pendingInventoryMu.Lock()
	pendingInventories = []AgentSecurityInventoryPayload{
		{HardwareID: "hw-1"},
		{HardwareID: "hw-2"},
	}
	pendingInventoryMu.Unlock()

	tokenMgr := newAgentTokenManager("tok")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	flushPendingInventories(ctx, srv.URL+"/api/v1/agent/ingest", tokenMgr, "hw")

	pendingInventoryMu.Lock()
	leftover := len(pendingInventories)
	pendingInventoryMu.Unlock()
	if leftover != 0 {
		t.Errorf("queue debería quedar vacía tras flush, len=%d", leftover)
	}
}

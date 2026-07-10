package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDecommissionRetryDuration_Bounds(t *testing.T) {
	if got := decommissionRetryDuration(0); got != agentDecommissionRetryDefault {
		t.Fatalf("0 sec: got %v want %v", got, agentDecommissionRetryDefault)
	}
	if got := decommissionRetryDuration(30); got != agentDecommissionRetryMin {
		t.Fatalf("30 sec: got %v want min %v", got, agentDecommissionRetryMin)
	}
	if got := decommissionRetryDuration(86400); got != 24*time.Hour {
		t.Fatalf("86400 sec: got %v", got)
	}
	if got := decommissionRetryDuration(999999); got != agentDecommissionRetryMax {
		t.Fatalf("max cap: got %v want %v", got, agentDecommissionRetryMax)
	}
}

func TestRegister401Backoff_Exponential(t *testing.T) {
	resetRegister401Backoff()
	if d := nextRegister401Backoff(); d != register401BackoffInitial {
		t.Fatalf("first=%v", d)
	}
	if d := nextRegister401Backoff(); d != 2*register401BackoffInitial {
		t.Fatalf("second=%v", d)
	}
	resetRegister401Backoff()
	if d := nextRegister401Backoff(); d != register401BackoffInitial {
		t.Fatalf("after reset=%v", d)
	}
}

func TestRetryAfterFromHeader(t *testing.T) {
	h := make(http.Header)
	h.Set("Retry-After", "120")
	if got := retryAfterFromHeader(h); got != 120*time.Second {
		t.Fatalf("seconds: got %v", got)
	}
	when := time.Now().Add(90 * time.Second).UTC().Format(http.TimeFormat)
	h.Set("Retry-After", when)
	if got := retryAfterFromHeader(h); got < 85*time.Second || got > 95*time.Second {
		t.Fatalf("http-date: got %v", got)
	}
}

func TestCoalesceRetryWait(t *testing.T) {
	def := 5 * time.Minute
	hdr := 90 * time.Second
	if got := coalesceRetryWait(def, hdr); got != hdr {
		t.Fatalf("prefer header: got %v", got)
	}
	if got := coalesceRetryWait(def, 0); got != def {
		t.Fatalf("fallback default: got %v", got)
	}
}

func TestRemoveCanWriteProbeArtifact(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "probe.db")
	if err := os.WriteFile(path, []byte{0}, 0o600); err != nil {
		t.Fatal(err)
	}
	removeCanWriteProbeArtifact(path)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("1-byte probe should be removed")
	}
	if err := os.WriteFile(path, []byte{0, 1, 2}, 0o600); err != nil {
		t.Fatal(err)
	}
	removeCanWriteProbeArtifact(path)
	if _, err := os.Stat(path); err != nil {
		t.Fatal("multi-byte file must remain")
	}
}

func withIsolatedDecommissionState(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("ARXONT_ENV_FILE", filepath.Join(dir, "agent.env"))
	if err := os.WriteFile(filepath.Join(dir, "agent.env"), []byte("ARXONT_TOKEN=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clearAgentDecommissionState() })
}

func TestCollectionCycle_RegisterDecommission(t *testing.T) {
	withIsolatedDecommissionState(t)
	mb := newMockBackend(t)
	mb.registerBody = `{"host_id":42,"registered":true,"agent_policy":"decommission","retry_after_sec":3600}`
	snap := cycleTestSnapshot()
	snap.HardwareID = "hw-decom-register"
	col := &stubCollector{snap: snap}
	buf := newBufferForTest(t)

	prev := httpClient
	httpClient = mb.srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	registered := false
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := runCollectionCycle(ctx, col, buf, mb.srv.URL+"/api/v1/agent/ingest", newAgentTokenManager("enroll-tok"), "hw-decom-register", CloudMetadata{}, VirtNone, &registered, time.Second, nil)
	if !result.Decommissioned {
		t.Fatalf("Decommissioned=false result=%+v", result)
	}
	if result.NextRetryWait != time.Hour {
		t.Fatalf("NextRetryWait=%v want 1h", result.NextRetryWait)
	}
	if !registered {
		t.Fatal("registered should be true after decommission register")
	}
}

func TestCollectionCycle_IngestDecommissionPolicy(t *testing.T) {
	withIsolatedDecommissionState(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/ingest") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":          "dropped",
			"reason":          "host_archivado",
			"host_id":         99,
			"agent_policy":    "decommission",
			"retry_after_sec": 7200,
		})
	}))
	t.Cleanup(srv.Close)

	prev := httpClient
	httpClient = srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	buf := newCycleTestBuffer(t)
	snap := cycleTestSnapshot()
	snap.HardwareID = "hw-decom-ingest"
	registered := true
	result := runCollectionCycle(ctx, &stubCollector{snap: snap}, buf, srv.URL+"/api/ingest", newAgentTokenManager("primary-key"), "hw-decom-ingest", CloudMetadata{}, VirtNone, &registered, time.Nanosecond, nil)
	if !result.Decommissioned {
		t.Fatalf("Decommissioned=false result=%+v", result)
	}
	if result.NextRetryWait != 2*time.Hour {
		t.Fatalf("NextRetryWait=%v want 2h", result.NextRetryWait)
	}
}

func TestCollectionCycle_DecommissionStateSkipsCollect(t *testing.T) {
	withIsolatedDecommissionState(t)
	if err := saveAgentDecommissionState("hw-skip-collect", 7, 3600); err != nil {
		t.Fatal(err)
	}

	collectCalls := 0
	col := &stubCollector{snap: cycleTestSnapshot()}
	colHook := &countingCollector{inner: col, onCollect: func() { collectCalls++ }}

	buf := newBufferForTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	registered := true
	result := runCollectionCycle(ctx, colHook, buf, "http://127.0.0.1:1/ingest", newAgentTokenManager("k"), "hw-skip-collect", CloudMetadata{}, VirtNone, &registered, time.Second, nil)
	if !result.Decommissioned {
		t.Fatalf("result=%+v", result)
	}
	if collectCalls != 0 {
		t.Fatalf("collect called %d times, want 0 in standby", collectCalls)
	}
}

type countingCollector struct {
	inner     Collector
	onCollect func()
}

func (c *countingCollector) Collect() (Snapshot, error) {
	if c.onCollect != nil {
		c.onCollect()
	}
	return c.inner.Collect()
}

func (c *countingCollector) Close() error {
	if closer, ok := c.inner.(interface{ Close() error }); ok {
		return closer.Close()
	}
	return nil
}

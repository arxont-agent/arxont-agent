package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// stubCollector implementa Collector para tests de runCollectionCycle sin eBPF real.
type stubCollector struct {
	snap Snapshot
	err  error
}

func (c *stubCollector) Collect() (Snapshot, error) {
	if c.err != nil {
		return Snapshot{}, c.err
	}
	return c.snap, nil
}

func (c *stubCollector) Close() error { return nil }

func newCycleTestBuffer(t *testing.T) *localBuffer {
	t.Helper()
	p := filepath.Join(t.TempDir(), "cycle.buf.db")
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })
	return buf
}

func cycleTestSnapshot() Snapshot {
	s := testSnapshot("cycle-test")
	s.HardwareID = "hw-cycle-test"
	return s
}

func assertBufferEmpty(t *testing.T, buf *localBuffer) {
	t.Helper()
	n, err := buf.bucketKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("buffer keys=%d want 0", n)
	}
	pend, _ := buf.pendingCountAndApproxBytes()
	if pend != 0 {
		t.Fatalf("pending=%d want 0", pend)
	}
}

func assertBufferCount(t *testing.T, buf *localBuffer, want int) {
	t.Helper()
	pend, _ := buf.pendingCountAndApproxBytes()
	if pend != want {
		t.Fatalf("pending=%d want %d", pend, want)
	}
}

func runCollectionCycleForTest(t *testing.T, handler http.HandlerFunc) (collectionCycleResult, *localBuffer) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/ingest" {
			handler(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)

	buf := newCycleTestBuffer(t)
	registered := true

	result := runCollectionCycle(
		ctx,
		&stubCollector{snap: cycleTestSnapshot()},
		buf,
		srv.URL+"/api/ingest",
		newAgentTokenManager("test-ingest-key"),
		"hw-cycle-test",
		CloudMetadata{},
		VirtNone,
		&registered,
		time.Nanosecond,
		nil,
	)
	return result, buf
}

// TestCollectionCycleNormal — runCollectionCycle: sendSnapshot OK → collectionCycleResult vacío, buffer sin encolar.
func TestCollectionCycleNormal(t *testing.T) {
	t.Parallel()
	result, buf := runCollectionCycleForTest(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok", "reason": "", "inserted": true,
		})
	})
	if result.Err != nil {
		t.Fatalf("Err=%v want nil", result.Err)
	}
	if result.HostPaused || result.HostLimitReached || result.NextRetryWait > 0 {
		t.Fatalf("unexpected flags: %+v", result)
	}
	assertBufferEmpty(t, buf)
}

// TestCollectionCycleLegacyHostPaused60Min — reason legacy host_paused: 60m (retrocompat).
func TestCollectionCycleLegacyHostPaused60Min(t *testing.T) {
	t.Parallel()
	result, buf := runCollectionCycleForTest(t, droppedReasonHandler("host_paused"))
	if !result.HostPaused {
		t.Fatal("HostPaused want true")
	}
	if result.NextRetryWait != 60*time.Minute {
		t.Fatalf("NextRetryWait=%v want 60m", result.NextRetryWait)
	}
	assertBufferEmpty(t, buf)
}

func TestCollectionCycleHostExcedente30Min(t *testing.T) {
	t.Parallel()
	result, buf := runCollectionCycleForTest(t, droppedReasonHandler("host_excedente"))
	if result.HostPaused {
		t.Fatal("HostPaused want false for excedente")
	}
	if result.NextRetryWait != 30*time.Minute {
		t.Fatalf("NextRetryWait=%v want 30m", result.NextRetryWait)
	}
	assertBufferEmpty(t, buf)
}

func TestCollectionCycleTrialVencido60Min(t *testing.T) {
	t.Parallel()
	result, buf := runCollectionCycleForTest(t, droppedReasonHandler("trial_vencido"))
	if !result.HostPaused {
		t.Fatal("HostPaused want true")
	}
	if result.NextRetryWait != 60*time.Minute {
		t.Fatalf("NextRetryWait=%v want 60m", result.NextRetryWait)
	}
	assertBufferEmpty(t, buf)
}

func TestCollectionCycleOrgSuspendida2Hours(t *testing.T) {
	t.Parallel()
	result, buf := runCollectionCycleForTest(t, droppedReasonHandler("org_suspendida"))
	if !result.HostPaused {
		t.Fatal("HostPaused want true")
	}
	if result.NextRetryWait != 2*time.Hour {
		t.Fatalf("NextRetryWait=%v want 2h", result.NextRetryWait)
	}
	assertBufferEmpty(t, buf)
}

func TestCollectionCycleHostArchivado2Hours(t *testing.T) {
	t.Parallel()
	result, buf := runCollectionCycleForTest(t, droppedReasonHandler("host_archivado"))
	if result.NextRetryWait != 2*time.Hour {
		t.Fatalf("NextRetryWait=%v want 2h", result.NextRetryWait)
	}
	assertBufferEmpty(t, buf)
}

func droppedReasonHandler(reason string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "dropped", "reason": reason,
		})
	}
}

// TestCollectionCycleHostLimitReached — dropped+reason host_limit_reached: HostLimitReached, 30m, sin encolar.
func TestCollectionCycleHostLimitReached(t *testing.T) {
	t.Parallel()
	result, buf := runCollectionCycleForTest(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "dropped", "reason": "host_limit_reached",
		})
	})
	if !result.HostLimitReached {
		t.Fatal("HostLimitReached want true")
	}
	if result.NextRetryWait != 30*time.Minute {
		t.Fatalf("NextRetryWait=%v want 30m", result.NextRetryWait)
	}
	if result.HostPaused {
		t.Fatal("HostPaused want false")
	}
	assertBufferEmpty(t, buf)
}

// TestCollectionCycleDropped — dropped+host_archived: sin flags de pausa/límite, sin encolar.
func TestCollectionCycleDropped(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/ingest" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "dropped", "reason": "host_archived",
		})
	}))
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)

	buf := newCycleTestBuffer(t)
	registered := true
	result := runCollectionCycle(
		ctx,
		&stubCollector{snap: cycleTestSnapshot()},
		buf,
		srv.URL+"/api/ingest",
		newAgentTokenManager("test-key"),
		"hw-cycle-test",
		CloudMetadata{},
		VirtNone,
		&registered,
		time.Nanosecond,
		nil,
	)
	if result.HostPaused || result.HostLimitReached {
		t.Fatalf("pause/limit flags set: %+v", result)
	}
	assertBufferEmpty(t, buf)
}

// TestCollectionCycleNetworkError — sendSnapshot falla: encola 1 snapshot, sin pausa.
func TestCollectionCycleNetworkError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)

	buf := newCycleTestBuffer(t)
	registered := true
	result := runCollectionCycle(
		ctx,
		&stubCollector{snap: cycleTestSnapshot()},
		buf,
		srv.URL+"/api/ingest",
		newAgentTokenManager("test-key"),
		"hw-cycle-test",
		CloudMetadata{},
		VirtNone,
		&registered,
		time.Nanosecond,
		nil,
	)
	if result.HostPaused || result.HostLimitReached {
		t.Fatalf("unexpected pause/limit: %+v", result)
	}
	assertBufferCount(t, buf, 1)
}

// TestCycleQuotaHostExceeded5Min — quota_host_exceeded → espera 5 min.
func TestCycleQuotaHostExceeded5Min(t *testing.T) {
	t.Parallel()
	result, buf := runCollectionCycleForTest(t, droppedReasonHandler("quota_host_exceeded"))
	if result.NextRetryWait != 5*time.Minute {
		t.Fatalf("NextRetryWait=%v want 5m", result.NextRetryWait)
	}
	if result.HostPaused || result.HostLimitReached {
		t.Fatalf("unexpected flags: %+v", result)
	}
	assertBufferEmpty(t, buf)
}

// TestCollectionCycleQuotaExceededLegacy5Min — quota_exceeded legacy → 5 min.
func TestCollectionCycleQuotaExceededLegacy5Min(t *testing.T) {
	t.Parallel()
	result, buf := runCollectionCycleForTest(t, droppedReasonHandler("quota_exceeded"))
	if result.NextRetryWait != 5*time.Minute {
		t.Fatalf("NextRetryWait=%v want 5m", result.NextRetryWait)
	}
	assertBufferEmpty(t, buf)
}

// TestCollectionCycleHTTP402 — HTTP 402 en ingesta: HostLimitReached, 30m, sin encolar.
func TestCollectionCycleHTTP402(t *testing.T) {
	t.Parallel()
	result, buf := runCollectionCycleForTest(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(`{"status":"payment_required"}`))
	})
	if !result.HostLimitReached {
		t.Fatal("HostLimitReached want true")
	}
	if result.NextRetryWait != 30*time.Minute {
		t.Fatalf("NextRetryWait=%v want 30m", result.NextRetryWait)
	}
	assertBufferEmpty(t, buf)
}

// TestCollectCycleBudget vive en `cycle_budget_linux_test.go` porque
// referencia tipos solo definidos en `collector_linux.go`
// (`procLightRow`, `enrichTopProcessesFromLightRows`). Bloque E #28
// movió este test a un archivo con build tag `linux` para que el
// cross-vet en Windows/macOS pase limpio.

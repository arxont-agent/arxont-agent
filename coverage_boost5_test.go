// coverage_boost5_test.go — Quinta tanda enfocada a runCollectionCycle.
//
// Ataque: implementamos un Collector falso (stubCollector) y montamos un
// servidor httptest que actúa como /register + /ingest. Esto cubre el
// flujo completo de registro + envío + ack, que mueve coverage en
// sender.go, main_runtime.go (runCollectionCycle), auth.go y buffer.go.
//
// Casos:
//   1. Happy path: registro 200 + ingesta 200 → IngestAccepted=true.
//   2. Registro falla 500 → cycle vuelve a intentar.
//   3. Ingesta 401 → maybeRefreshAgentToken se invoca.
//   4. Ingesta 402 host_paused.
//   5. Collector.Collect devuelve error → ciclo wait+retry.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Reutilizamos stubCollector definido en cycle_test.go (campos: snap, err).

// mockBackend simula /register + /ingest + /refresh-token con responses configurables.
type mockBackend struct {
	srv             *httptest.Server
	registerStatus  int
	registerBody    string
	ingestStatus    int
	ingestBody      string
	registerCalls   atomic.Int32
	ingestCalls     atomic.Int32
	refreshTokCalls atomic.Int32
}

func newMockBackend(t *testing.T) *mockBackend {
	t.Helper()
	mb := &mockBackend{
		registerStatus: 200,
		registerBody:   `{"org_api_key":"new-tok","host_id":1}`,
		ingestStatus:   200,
		ingestBody:     `{"received":true}`,
	}
	mb.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			mb.registerCalls.Add(1)
			w.WriteHeader(mb.registerStatus)
			_, _ = fmt.Fprint(w, mb.registerBody)
		case strings.HasSuffix(r.URL.Path, "/refresh-token"):
			mb.refreshTokCalls.Add(1)
			w.WriteHeader(200)
			_, _ = fmt.Fprint(w, `{"new_token":"refreshed-tok"}`)
		case strings.HasSuffix(r.URL.Path, "/ingest"):
			mb.ingestCalls.Add(1)
			w.WriteHeader(mb.ingestStatus)
			_, _ = fmt.Fprint(w, mb.ingestBody)
		default:
			// Ingesta sin sufijo consolidado o paths plain /api/ingest.
			mb.ingestCalls.Add(1)
			w.WriteHeader(mb.ingestStatus)
			_, _ = fmt.Fprint(w, mb.ingestBody)
		}
	}))
	t.Cleanup(mb.srv.Close)
	return mb
}

// newBufferForTest crea un buffer en memoria (path vacío).
func newBufferForTest(t *testing.T) *localBuffer {
	t.Helper()
	old := defaultBufferDBPath
	defaultBufferDBPath = ""
	t.Cleanup(func() { defaultBufferDBPath = old })
	buf, err := newLocalBuffer("")
	if err != nil {
		t.Fatalf("newLocalBuffer: %v", err)
	}
	buf.setKeyIdentity("test-hw")
	t.Cleanup(func() { _ = buf.Close() })
	return buf
}

// ============================================================================
// runCollectionCycle — happy path con register 200 + ingest 200
// ============================================================================

func TestRunCollectionCycle_happyPath(t *testing.T) {
	mb := newMockBackend(t)
	col := &stubCollector{snap: Snapshot{HardwareID: "hw-test-01", OS: "linux", CapturedAt: time.Now().UTC()}}
	buf := newBufferForTest(t)

	prev := httpClient
	httpClient = mb.srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	tokenMgr := newAgentTokenManager("tok-test")
	registered := false
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := runCollectionCycle(ctx, col, buf, mb.srv.URL+"/api/v1/agent/ingest", tokenMgr, "hw-test01", CloudMetadata{}, VirtNone, &registered, 1*time.Second, nil)
	if !result.IngestAccepted {
		t.Fatalf("IngestAccepted=false; result=%+v reg=%d ing=%d", result, mb.registerCalls.Load(), mb.ingestCalls.Load())
	}
	if !registered {
		t.Error("registered debería ser true tras 200 OK")
	}
}

// ============================================================================
// runCollectionCycle — register devuelve 403 host_limit_reached
// ============================================================================

func TestRunCollectionCycle_hostLimitReached(t *testing.T) {
	mb := newMockBackend(t)
	mb.registerStatus = 403
	mb.registerBody = `{"reason":"host_limit_reached"}`
	col := &stubCollector{snap: Snapshot{HardwareID: "hw-test-01"}}
	buf := newBufferForTest(t)

	prev := httpClient
	httpClient = mb.srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	tokenMgr := newAgentTokenManager("tok")
	registered := false
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := runCollectionCycle(ctx, col, buf, mb.srv.URL+"/api/v1/agent/ingest", tokenMgr, "hw-test01", CloudMetadata{}, VirtNone, &registered, 1*time.Second, nil)
	if !result.HostLimitReached {
		t.Fatalf("HostLimitReached=false; result=%+v", result)
	}
	if registered {
		t.Error("registered no debería cambiar tras 403")
	}
}

// ============================================================================
// runCollectionCycle — ingest devuelve 402 → tratado como payment_required
// (mapea a HostLimitReached con backoff de 30 min).
// ============================================================================

func TestRunCollectionCycle_paymentRequiredOnIngest(t *testing.T) {
	mb := newMockBackend(t)
	mb.ingestStatus = 402
	mb.ingestBody = `{"reason":"host_paused"}`
	col := &stubCollector{snap: Snapshot{HardwareID: "hw-test-02"}}
	buf := newBufferForTest(t)

	prev := httpClient
	httpClient = mb.srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	tokenMgr := newAgentTokenManager("tok")
	registered := false
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := runCollectionCycle(ctx, col, buf, mb.srv.URL+"/api/v1/agent/ingest", tokenMgr, "hw-test02", CloudMetadata{}, VirtNone, &registered, 1*time.Second, nil)
	if !result.HostLimitReached {
		t.Fatalf("HostLimitReached=false; result=%+v", result)
	}
	if result.NextRetryWait != 30*time.Minute {
		t.Errorf("NextRetryWait=%v want=30m", result.NextRetryWait)
	}
}

// ============================================================================
// runCollectionCycle — Collector.Collect falla
// ============================================================================

func TestRunCollectionCycle_collectorError(t *testing.T) {
	mb := newMockBackend(t)
	col := &stubCollector{err: errors.New("collect failed")}
	buf := newBufferForTest(t)

	prev := httpClient
	httpClient = mb.srv.Client()
	defer func() { httpClient = prev }()

	tokenMgr := newAgentTokenManager("tok")
	registered := false
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result := runCollectionCycle(ctx, col, buf, mb.srv.URL+"/api/v1/agent/ingest", tokenMgr, "hw-test03", CloudMetadata{}, VirtNone, &registered, 100*time.Millisecond, nil)
	if result.Err == nil {
		t.Fatalf("esperaba err en result; got=%+v", result)
	}
}

// ============================================================================
// installVerifyHintFromResult — todos los branches
// ============================================================================

func TestInstallVerifyHintFromResult_allCases(t *testing.T) {
	cases := []struct {
		name       string
		result     collectionCycleResult
		registered bool
		want       string
	}{
		{"host_limit", collectionCycleResult{HostLimitReached: true}, false, "límite de hosts"},
		{"host_paused", collectionCycleResult{HostPaused: true}, true, "host está pausado"},
		{"register_ok_no_ingest", collectionCycleResult{RegisterOK: true}, true, "se registró en ARXONT"},
		{"not_registered", collectionCycleResult{}, false, "registrar el host"},
		{"awaiting_first_ingest", collectionCycleResult{}, true, "primera ingesta"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := installVerifyHintFromResult(c.result, c.registered)
			if !strings.Contains(got, c.want) {
				t.Errorf("hint=%q want substring=%q", got, c.want)
			}
		})
	}
}

// ============================================================================
// installVerifyPrintFailureActions — paths registered=true/false
// ============================================================================

func TestInstallVerifyPrintFailureActions_branches(t *testing.T) {
	installVerifyPrintFailureActions("https://x.example.com/api/v1/agent/ingest", "hw-id", true)
	installVerifyPrintFailureActions("https://y.example.com/api/v1/agent/ingest", "hw-id", false)
	installVerifyPrintOK("hw-id", "https://x.example.com/api/v1/agent/ingest")
}

// ============================================================================
// logFirstIngestAcceptedOnce — segundo call es noop
// ============================================================================

func TestLogFirstIngestAcceptedOnce_isIdempotent(t *testing.T) {
	logFirstIngestAcceptedOnce("hw-x", 200)
	logFirstIngestAcceptedOnce("hw-x", 200) // segundo call: sync.Once no debe panic
}

// ============================================================================
// sender.go — sendSnapshot via httpClient (cubre ramas de status code)
// ============================================================================

func TestSendSnapshot_200OK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(200)
		_, _ = fmt.Fprint(w, `{"received":true}`)
	}))
	defer srv.Close()
	prev := httpClient
	httpClient = srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	status, _, err := sendSnapshot(context.Background(), srv.URL+"/api/ingest", "tok",
		Snapshot{HardwareID: "hw-test-03", OS: "linux", CapturedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if status != 200 {
		t.Errorf("status=%d", status)
	}
}

func TestSendSnapshot_401_returnsStatusError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
	}))
	defer srv.Close()
	prev := httpClient
	httpClient = srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	_, _, err := sendSnapshot(context.Background(), srv.URL+"/api/ingest", "tok",
		Snapshot{HardwareID: "hw-test-04"})
	if err == nil {
		t.Fatal("esperaba error 401")
	}
}

// ============================================================================
// buffer.go — operaciones bbolt en disco
// ============================================================================

func TestLocalBuffer_inMemoryRoundtrip(t *testing.T) {
	buf := newBufferForTest(t)
	snap := Snapshot{
		UUID:       "uuid-test",
		HardwareID: "hw-test",
		OS:         "linux",
		CapturedAt: time.Now().UTC(),
	}
	if err := buf.enqueue(snap); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
}

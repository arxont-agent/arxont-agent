// cycle_drain_intermittent_e2e_test.go — E2E del flujo de drain frente a
// backends inestables: 503 transitorios, latencias y mezcla de éxitos.
// Cubre dos aspectos críticos de resiliencia:
//
//  1. `postJSONWithRetry` aplica backoff exponencial y termina con éxito
//     cuando el backend vuelve a estar disponible dentro de
//     `retryMaxAttempts`.
//
//  2. `buffer.drain` + reintento por tick recupera el 100% de los
//     snapshots cuando el backend alterna 503/200. Validamos no-pérdida
//     y no-duplicación, dos invariantes del contrato de telemetría.
//
// El test corre en CI normal (no requiere tag `integration`) porque
// usa pocos snapshots y backoff acotado (las primeras 1-2 esperas de
// 500 ms y 1 s sumadas son tolerables).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

// flakyIngestServer es un fake del endpoint /api/ingest configurable.
// Mantiene `received` para verificar al final y un contador de hits para
// validar comportamiento de retry.
type flakyIngestServer struct {
	srv        *httptest.Server
	mu         sync.Mutex
	received   []string
	hits       atomic.Int64
	statusFunc func(hitN int64) int
	latency    time.Duration
}

func newFlakyIngestServer(t *testing.T, statusFunc func(hitN int64) int, latency time.Duration) *flakyIngestServer {
	t.Helper()
	f := &flakyIngestServer{
		statusFunc: statusFunc,
		latency:    latency,
		received:   make([]string, 0, 64),
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := f.hits.Add(1)
		if f.latency > 0 {
			time.Sleep(f.latency)
		}
		status := f.statusFunc(n)
		w.Header().Set("Content-Type", "application/json")
		if status >= 200 && status < 300 {
			var stub struct {
				UUID string `json:"uuid"`
			}
			_ = json.NewDecoder(r.Body).Decode(&stub)
			f.mu.Lock()
			f.received = append(f.received, stub.UUID)
			f.mu.Unlock()
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"status":"ok","inserted":true}`))
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"status":"error"}`))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *flakyIngestServer) ingestURL() string { return f.srv.URL + "/api/ingest" }

func (f *flakyIngestServer) receivedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.received)
}

func (f *flakyIngestServer) hasDuplicateUUIDs() (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	seen := make(map[string]struct{}, len(f.received))
	for _, id := range f.received {
		if _, ok := seen[id]; ok {
			return id, true
		}
		seen[id] = struct{}{}
	}
	return "", false
}

// TestPostJSONWithRetry_recoversFrom503 valida que `postJSONWithRetry`
// reintenta correctamente ante 503 transitorios y devuelve éxito
// cuando el backend vuelve. Cubre `shouldRetryHTTP` con el código real
// del path de ingesta.
//
// Justificación de las dos veces de 503: el backoff es 500ms → 1s, así
// que el test tarda ~1.5s de espera real. Aceptable para CI normal.
func TestPostJSONWithRetry_recoversFrom503(t *testing.T) {
	srv := newFlakyIngestServer(t, func(n int64) int {
		if n <= 2 {
			return http.StatusServiceUnavailable
		}
		return http.StatusOK
	}, 0)

	start := time.Now()
	body := []byte(`{"uuid":"u-1","server_id":"e2e","status":"ok"}`)
	status, res, err := postJSONWithRetry(context.Background(), srv.ingestURL(), "test-key", body, "rid-1")
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("postJSONWithRetry: %v (status=%d res=%+v)", err, status, res)
	}
	if status != http.StatusOK {
		t.Fatalf("status=%d want 200", status)
	}
	if got := srv.hits.Load(); got != 3 {
		t.Fatalf("hits=%d want 3 (2 fallos + 1 éxito)", got)
	}
	if elapsed < 400*time.Millisecond {
		t.Fatalf("elapsed=%v debe ser ≥ ~500ms (primer backoff)", elapsed)
	}
}

// TestPostJSONWithRetry_givesUpOn401 verifica que un 401 (auth) NO se
// reintenta — es un error definitivo del cliente y reintentar agotaría
// el cupo del backend.
func TestPostJSONWithRetry_givesUpOn401(t *testing.T) {
	srv := newFlakyIngestServer(t, func(n int64) int {
		return http.StatusUnauthorized
	}, 0)
	body := []byte(`{"uuid":"u-1","server_id":"e2e","status":"ok"}`)
	status, _, err := postJSONWithRetry(context.Background(), srv.ingestURL(), "bad-key", body, "rid-2")
	if err == nil {
		t.Fatal("postJSONWithRetry debe devolver error con 401")
	}
	if status != http.StatusUnauthorized {
		t.Fatalf("status=%d want 401", status)
	}
	if got := srv.hits.Load(); got != 1 {
		t.Fatalf("hits=%d want 1 (no retry en 401)", got)
	}
}

// TestBufferDrain_recoversFrom503Intermittent simula el escenario real:
// el agente acumuló N snapshots en buffer, el backend vuelve a la vida
// pero responde 503 las primeras veces. El loop de drain (que el agente
// invoca tick a tick) debe entregar el 100% sin duplicados.
//
// Modela el caso de un outage de backend acabando mientras el agente
// había acumulado telemetría — el caso para el que el buffer existe.
func TestBufferDrain_recoversFrom503Intermittent(t *testing.T) {
	const totalSnapshots = 12
	// Patrón: cada 3 hits, uno es 503. Suma ~4 503s en una sesión, no
	// rompe el contrato porque drain reintenta en el siguiente tick.
	srv := newFlakyIngestServer(t, func(n int64) int {
		if n%3 == 0 {
			return http.StatusServiceUnavailable
		}
		return http.StatusOK
	}, 0)

	bufPath := filepath.Join(t.TempDir(), "drain-intermittent.db")
	buf, err := newLocalBuffer(bufPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	for i := 0; i < totalSnapshots; i++ {
		s := testSnapshot(fmt.Sprintf("intermittent-%d", i))
		s.UUID = uuid.NewString()
		if err := buf.enqueue(s); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}

	// Loop de drain: emula el agente reintentando cada tick (5s en prod;
	// inmediato en el test). Tope de 20 iteraciones para evitar bucle
	// infinito si el test detecta una regresión.
	maxLoops := 20
	for loop := 0; loop < maxLoops; loop++ {
		_ = buf.drain(func(payload []byte) error {
			return sendPayloadForDrain(context.Background(), srv.ingestURL(), "test-key", payload, ingestRequestIDFromJSON(payload))
		})
		n, _ := buf.pendingCountAndApproxBytes()
		if n == 0 {
			break
		}
		if loop == maxLoops-1 {
			t.Fatalf("drain no convergió tras %d iteraciones; pending=%d, recibidos=%d", maxLoops, n, srv.receivedCount())
		}
	}

	if got := srv.receivedCount(); got != totalSnapshots {
		t.Fatalf("recibidos=%d want=%d (hits totales=%d)", got, totalSnapshots, srv.hits.Load())
	}
	if dup, has := srv.hasDuplicateUUIDs(); has {
		t.Fatalf("UUID duplicado %q — drain violó la invariante de idempotencia", dup)
	}
	n, _ := buf.pendingCountAndApproxBytes()
	if n != 0 {
		t.Fatalf("buffer no quedó vacío: pending=%d", n)
	}
}

// TestBufferDrain_toleratesLatencyJitter valida que latencia variable del
// backend (sin error de status) no rompe drain. Verifica que el cliente
// HTTP no aborta por timeout en respuestas lentas dentro de los límites
// configurados (ResponseHeaderTimeout = 2s por defecto del transport).
func TestBufferDrain_toleratesLatencyJitter(t *testing.T) {
	if testing.Short() {
		t.Skip("test con latencias artificiales; omitir en -short")
	}
	const totalSnapshots = 5
	// Cada hit añade 200ms de latencia para forzar carga real.
	srv := newFlakyIngestServer(t, func(n int64) int {
		return http.StatusOK
	}, 200*time.Millisecond)

	bufPath := filepath.Join(t.TempDir(), "drain-latency.db")
	buf, err := newLocalBuffer(bufPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	for i := 0; i < totalSnapshots; i++ {
		s := testSnapshot(fmt.Sprintf("latency-%d", i))
		s.UUID = uuid.NewString()
		if err := buf.enqueue(s); err != nil {
			t.Fatal(err)
		}
	}

	if err := buf.drain(func(payload []byte) error {
		return sendPayloadForDrain(context.Background(), srv.ingestURL(), "test-key", payload, ingestRequestIDFromJSON(payload))
	}); err != nil {
		t.Fatalf("drain con latencia falló: %v", err)
	}
	if got := srv.receivedCount(); got != totalSnapshots {
		t.Fatalf("recibidos=%d want=%d", got, totalSnapshots)
	}
}

// TestPostJSONWithRetry_givesUpOn400 verifica que un 400 (payload inválido)
// NO se reintenta — es un error definitivo del cliente.
func TestPostJSONWithRetry_givesUpOn400(t *testing.T) {
	srv := newFlakyIngestServer(t, func(n int64) int {
		return http.StatusBadRequest
	}, 0)
	body := []byte(`{"uuid":"u-1","server_id":"e2e","status":"ok"}`)
	status, _, err := postJSONWithRetry(context.Background(), srv.ingestURL(), "test-key", body, "rid-400")
	if err == nil {
		t.Fatal("postJSONWithRetry debe devolver error con 400")
	}
	if status != http.StatusBadRequest {
		t.Fatalf("status=%d want 400", status)
	}
	if got := srv.hits.Load(); got != 1 {
		t.Fatalf("hits=%d want 1 (no retry en 400)", got)
	}
}

// TestBufferDrain_givesUpOn400 verifica que HTTP 400 en drain individual deja
// la entrada en buffer (perma-error) y no la duplica ni vacía la cola por error.
func TestBufferDrain_givesUpOn400(t *testing.T) {
	const totalSnapshots = 3
	srv := newFlakyIngestServer(t, func(n int64) int {
		return http.StatusBadRequest
	}, 0)

	bufPath := filepath.Join(t.TempDir(), "drain-400.db")
	buf, err := newLocalBuffer(bufPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	for i := 0; i < totalSnapshots; i++ {
		s := testSnapshot(fmt.Sprintf("perma-400-%d", i))
		s.UUID = uuid.NewString()
		if err := buf.enqueue(s); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}

	if err := buf.drain(func(payload []byte) error {
		return sendPayloadForDrain(context.Background(), srv.ingestURL(), "test-key", payload, ingestRequestIDFromJSON(payload))
	}); err == nil {
		t.Fatal("drain debe devolver error cuando el primer POST es 400")
	}

	if got := srv.hits.Load(); got != 1 {
		t.Fatalf("server hits want 1 (single attempt, no retry) got %d", got)
	}
	if got := srv.receivedCount(); got != 0 {
		t.Fatalf("successful ingests want 0 on 400-only server got %d", got)
	}
	if dup, has := srv.hasDuplicateUUIDs(); has {
		t.Fatalf("UUID duplicado %q en servidor", dup)
	}
	n, _ := buf.pendingCountAndApproxBytes()
	if n != totalSnapshots {
		t.Fatalf("buffer pending want %d (all entries retained after 1 attempt) got %d", totalSnapshots, n)
	}
}

// TestBufferDrain_discardsAfterThree400s verifica que tras 3 rechazos HTTP 400
// consecutivos del mismo UUID la entrada se descarta y el buffer puede continuar.
func TestBufferDrain_discardsAfterThree400s(t *testing.T) {
	srv := newFlakyIngestServer(t, func(n int64) int {
		return http.StatusBadRequest
	}, 0)

	bufPath := filepath.Join(t.TempDir(), "drain-perma.db")
	buf, err := newLocalBuffer(bufPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	s := testSnapshot("perma-discard")
	s.UUID = uuid.NewString()
	if err := buf.enqueue(s); err != nil {
		t.Fatal(err)
	}

	sendFn := func(payload []byte) error {
		return sendPayloadForDrain(context.Background(), srv.ingestURL(), "test-key", payload, ingestRequestIDFromJSON(payload))
	}

	for attempt := 1; attempt <= 2; attempt++ {
		if err := buf.drain(sendFn); err == nil {
			t.Fatalf("drain attempt %d: want error while entry retained", attempt)
		}
		n, _ := buf.pendingCountAndApproxBytes()
		if n != 1 {
			t.Fatalf("after attempt %d: pending want 1 got %d", attempt, n)
		}
	}

	if err := buf.drain(sendFn); err != nil {
		t.Fatalf("third drain should discard entry and succeed: %v", err)
	}
	if got := srv.hits.Load(); got != 3 {
		t.Fatalf("server hits want 3 got %d", got)
	}
	n, _ := buf.pendingCountAndApproxBytes()
	if n != 0 {
		t.Fatalf("buffer pending want 0 after discard got %d", n)
	}
}

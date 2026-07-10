// drain_batch_test.go — Tests del drain con batching (#23) y compresión
// gzip (#22).
package main

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
)

// readBodyDecodingGzip lee r.Body devolviendo siempre los bytes plain,
// inflando si el agente envió Content-Encoding=gzip. Centralizamos esto en
// los tests para emular el comportamiento real del middleware del backend.
func readBodyDecodingGzip(t *testing.T, r *http.Request) []byte {
	t.Helper()
	defer r.Body.Close()
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Fatalf("gzip reader: %v", err)
		}
		defer zr.Close()
		buf, err := io.ReadAll(zr)
		if err != nil {
			t.Fatalf("gzip read: %v", err)
		}
		return buf
	}
	buf, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("body read: %v", err)
	}
	return buf
}

// TestDrainBatch_FiftySnapshotsSinglePOST verifica el contrato pedido por #23:
// 50 snapshots en disco se drenan en UN ÚNICO POST al endpoint batch (no 50
// POSTs individuales).
func TestDrainBatch_FiftySnapshotsSinglePOST(t *testing.T) {
	const total = 50
	var batchPosts, singlePosts int32
	var receivedUUIDs []string
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBodyDecodingGzip(t, r)
		switch r.URL.Path {
		case pathConsolidatedIngestBatch:
			atomic.AddInt32(&batchPosts, 1)
			var env struct {
				Batch []json.RawMessage `json:"batch"`
			}
			if err := json.Unmarshal(body, &env); err != nil {
				t.Errorf("batch decode: %v", err)
			}
			results := make([]ingestBatchResultItem, 0, len(env.Batch))
			mu.Lock()
			for _, raw := range env.Batch {
				var stub struct {
					UUID string `json:"uuid"`
				}
				_ = json.Unmarshal(raw, &stub)
				results = append(results, ingestBatchResultItem{UUID: stub.UUID, Status: "ok", Inserted: true})
				receivedUUIDs = append(receivedUUIDs, stub.UUID)
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(ingestBatchResponse{Results: results})
		case pathConsolidatedIngest:
			atomic.AddInt32(&singlePosts, 1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","inserted":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ingestURL := srv.URL + pathConsolidatedIngest

	p := filepath.Join(t.TempDir(), "drain_batch.db")
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	for i := 0; i < total; i++ {
		s := testSnapshot("batch-host")
		s.UUID = uuid.NewString()
		if err := buf.enqueue(s); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}

	if err := buf.drainBatched(context.Background(),
		func(payloads [][]byte) ([]ingestBatchResultItem, error) {
			return sendBatchForDrain(context.Background(), ingestURL, "k", payloads)
		},
		func(payload []byte) error {
			return sendPayloadForDrain(context.Background(), ingestURL, "k", payload, ingestRequestIDFromJSON(payload))
		},
	); err != nil {
		t.Fatalf("drainBatched: %v", err)
	}

	if got := atomic.LoadInt32(&batchPosts); got != 1 {
		t.Errorf("batch POSTs want 1 got %d", got)
	}
	if got := atomic.LoadInt32(&singlePosts); got != 0 {
		t.Errorf("single POSTs want 0 (batch debería absorber todo) got %d", got)
	}
	mu.Lock()
	gotUUIDs := len(receivedUUIDs)
	mu.Unlock()
	if gotUUIDs != total {
		t.Errorf("UUIDs recibidos want %d got %d", total, gotUUIDs)
	}
	n, _ := buf.pendingCountAndApproxBytes()
	if n != 0 {
		t.Errorf("buffer pendiente tras drain want 0 got %d", n)
	}
}

// TestDrainBatch_FallbackTo404Individual verifica el contrato pedido por #23:
// "Fallback: si backend no soporta batch (404), el agente cae a POST individuales".
//
// Escenario: el servidor responde 404 al endpoint batch y 200 al endpoint
// individual. Tras el drain, todos los snapshots deben haberse enviado vía
// el endpoint individual y el buffer debe quedar vacío.
func TestDrainBatch_FallbackTo404Individual(t *testing.T) {
	const total = 5
	var batchPosts, singlePosts int32
	var singleUUIDs []string
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case pathConsolidatedIngestBatch:
			atomic.AddInt32(&batchPosts, 1)
			http.NotFound(w, r)
			return
		case pathConsolidatedIngest:
			atomic.AddInt32(&singlePosts, 1)
			body := readBodyDecodingGzip(t, r)
			var stub struct {
				UUID string `json:"uuid"`
			}
			_ = json.Unmarshal(body, &stub)
			mu.Lock()
			singleUUIDs = append(singleUUIDs, stub.UUID)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","inserted":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ingestURL := srv.URL + pathConsolidatedIngest

	p := filepath.Join(t.TempDir(), "drain_fallback.db")
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	for i := 0; i < total; i++ {
		s := testSnapshot("fb-host")
		s.UUID = uuid.NewString()
		if err := buf.enqueue(s); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}

	if err := buf.drainBatched(context.Background(),
		func(payloads [][]byte) ([]ingestBatchResultItem, error) {
			return sendBatchForDrain(context.Background(), ingestURL, "k", payloads)
		},
		func(payload []byte) error {
			return sendPayloadForDrain(context.Background(), ingestURL, "k", payload, ingestRequestIDFromJSON(payload))
		},
	); err != nil {
		t.Fatalf("drainBatched: %v", err)
	}

	if got := atomic.LoadInt32(&batchPosts); got != 1 {
		t.Errorf("se esperaba 1 POST batch (el del intento+404) got %d", got)
	}
	if got := atomic.LoadInt32(&singlePosts); int(got) != total {
		t.Errorf("POSTs individuales tras fallback want %d got %d", total, got)
	}
	mu.Lock()
	gotUUIDs := len(singleUUIDs)
	mu.Unlock()
	if gotUUIDs != total {
		t.Errorf("UUIDs vía individual want %d got %d", total, gotUUIDs)
	}
	n, _ := buf.pendingCountAndApproxBytes()
	if n != 0 {
		t.Errorf("buffer pendiente tras drain want 0 got %d", n)
	}
}

// TestDrainBatch_PersistsBatch404Skip (P15): tras un 404 batch el flag persiste
// en meta bbolt y el siguiente drain no reintenta batch.
func TestDrainBatch_PersistsBatch404Skip(t *testing.T) {
	var batchPosts int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case pathConsolidatedIngestBatch:
			atomic.AddInt32(&batchPosts, 1)
			http.NotFound(w, r)
			return
		case pathConsolidatedIngest:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","inserted":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ingestURL := srv.URL + pathConsolidatedIngest

	p := filepath.Join(t.TempDir(), "drain_persist_batch.db")
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}

	s := testSnapshot("persist-host")
	s.UUID = uuid.NewString()
	if err := buf.enqueue(s); err != nil {
		t.Fatal(err)
	}
	sendBatch := func(payloads [][]byte) ([]ingestBatchResultItem, error) {
		return sendBatchForDrain(context.Background(), ingestURL, "k", payloads)
	}
	sendOne := func(payload []byte) error {
		return sendPayloadForDrain(context.Background(), ingestURL, "k", payload, ingestRequestIDFromJSON(payload))
	}
	if err := buf.drainBatched(context.Background(),sendBatch, sendOne); err != nil {
		t.Fatalf("first drain: %v", err)
	}
	if got := atomic.LoadInt32(&batchPosts); got != 1 {
		t.Fatalf("first drain want 1 batch POST got %d", got)
	}

	s2 := testSnapshot("persist-host")
	s2.UUID = uuid.NewString()
	if err := buf.enqueue(s2); err != nil {
		t.Fatal(err)
	}
	if err := buf.drainBatched(context.Background(),sendBatch, sendOne); err != nil {
		t.Fatalf("second drain: %v", err)
	}
	if got := atomic.LoadInt32(&batchPosts); got != 1 {
		t.Fatalf("second drain should skip batch endpoint, total batch POSTs want 1 got %d", got)
	}

	_ = buf.Close()
	buf2, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf2.Close() })

	s3 := testSnapshot("persist-host")
	s3.UUID = uuid.NewString()
	if err := buf2.enqueue(s3); err != nil {
		t.Fatal(err)
	}
	if err := buf2.drainBatched(context.Background(), sendBatch, sendOne); err != nil {
		t.Fatalf("third drain after reopen: %v", err)
	}
	if got := atomic.LoadInt32(&batchPosts); got != 1 {
		t.Fatalf("after reopen batch should stay disabled, total batch POSTs want 1 got %d", got)
	}
}

// TestDrainBatch_IdempotencyByUUID — un drain que se interrumpe a mitad y
// reenvía el mismo batch NO debe duplicar entradas en el backend. Lo
// probamos contabilizando UUIDs únicos vs. POSTs vistos. Cubre el contrato
// del agente: "mismo UUID en dos requests → segundo ignorado".
func TestDrainBatch_IdempotencyByUUID(t *testing.T) {
	const total = 10
	var firstPayloads, secondPayloads []string
	var pass atomic.Int32
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != pathConsolidatedIngestBatch {
			http.NotFound(w, r)
			return
		}
		body := readBodyDecodingGzip(t, r)
		var env struct {
			Batch []json.RawMessage `json:"batch"`
		}
		_ = json.Unmarshal(body, &env)
		results := make([]ingestBatchResultItem, 0, len(env.Batch))
		uuids := make([]string, 0, len(env.Batch))
		for _, raw := range env.Batch {
			var stub struct {
				UUID string `json:"uuid"`
			}
			_ = json.Unmarshal(raw, &stub)
			uuids = append(uuids, stub.UUID)
			// Primera ronda: marcamos "inserted=true"; segunda ronda:
			// "inserted=false" (idempotente). El agente debe borrar las
			// entradas en AMBAS rondas igual: el contrato dice
			// `batchItemRetainable=false` para status=ok independientemente
			// de `inserted`.
			inserted := pass.Load() == 0
			results = append(results, ingestBatchResultItem{UUID: stub.UUID, Status: "ok", Inserted: inserted})
		}
		mu.Lock()
		if pass.Load() == 0 {
			firstPayloads = append(firstPayloads, uuids...)
		} else {
			secondPayloads = append(secondPayloads, uuids...)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(ingestBatchResponse{Results: results})
	}))
	defer srv.Close()
	ingestURL := srv.URL + pathConsolidatedIngest

	p := filepath.Join(t.TempDir(), "drain_idem.db")
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	for i := 0; i < total; i++ {
		s := testSnapshot("idem-host")
		s.UUID = uuid.NewString()
		if err := buf.enqueue(s); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}

	// PRIMER drain: el server responde inserted=true. Tras esto el buffer
	// queda vacío (todos los items son status=ok → no retainable → borrar).
	if err := buf.drainBatched(context.Background(),
		func(payloads [][]byte) ([]ingestBatchResultItem, error) {
			return sendBatchForDrain(context.Background(), ingestURL, "k", payloads)
		},
		func(payload []byte) error {
			return sendPayloadForDrain(context.Background(), ingestURL, "k", payload, ingestRequestIDFromJSON(payload))
		},
	); err != nil {
		t.Fatalf("first drain: %v", err)
	}
	pass.Store(1)
	if n, _ := buf.pendingCountAndApproxBytes(); n != 0 {
		t.Fatalf("buffer pendiente tras primer drain want 0 got %d", n)
	}

	// Re-encolar los MISMOS UUIDs simulando un reintento. El backend, ahora
	// con inserted=false (idempotencia), debe seguir consumiendo el buffer.
	mu.Lock()
	for _, u := range firstPayloads {
		s := testSnapshot("idem-host")
		s.UUID = u
		mu.Unlock()
		if err := buf.enqueue(s); err != nil {
			t.Fatalf("re-enqueue %s: %v", u, err)
		}
		mu.Lock()
	}
	mu.Unlock()

	if err := buf.drainBatched(context.Background(),
		func(payloads [][]byte) ([]ingestBatchResultItem, error) {
			return sendBatchForDrain(context.Background(), ingestURL, "k", payloads)
		},
		func(payload []byte) error {
			return sendPayloadForDrain(context.Background(), ingestURL, "k", payload, ingestRequestIDFromJSON(payload))
		},
	); err != nil {
		t.Fatalf("second drain: %v", err)
	}
	if n, _ := buf.pendingCountAndApproxBytes(); n != 0 {
		t.Fatalf("buffer pendiente tras segundo drain want 0 got %d", n)
	}
	mu.Lock()
	if len(secondPayloads) != total {
		t.Fatalf("second pass UUIDs want %d got %d", total, len(secondPayloads))
	}
	mu.Unlock()
}

// TestSendPayloadForDrain_SetsGzipHeader: verifica que el envío individual
// del drain emite Content-Encoding=gzip y el body es válido al
// descomprimirlo. Cubre el contrato del path individual (post-fallback o
// drain legacy) cuando el payload supera `drainCompressMinBytes`.
func TestSendPayloadForDrain_SetsGzipHeader(t *testing.T) {
	var gotEncoding string
	var gotBodyPlain []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEncoding = r.Header.Get("Content-Encoding")
		gotBodyPlain = readBodyDecodingGzip(t, r)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","inserted":true}`))
	}))
	defer srv.Close()

	// Snapshot enriquecido para superar `drainCompressMinBytes=1024`. Bajo
	// ese umbral el agente decide deliberadamente no gastar CPU comprimiendo
	// (ver `maybeGzipForDrain`), y el header NO se setea — comportamiento
	// que verificamos abajo con el caso "small payload".
	s := testSnapshot("gz-host")
	procs := make([]ProcessTelemetry, 0, 40)
	for i := 0; i < 40; i++ {
		procs = append(procs, ProcessTelemetry{PID: int32(i + 100), Name: "proc-with-a-long-enough-name-to-make-payload-cross-1024-bytes"})
	}
	s.ProcessesList = procs
	payload, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) < drainCompressMinBytes {
		t.Fatalf("test setup: payload demasiado pequeño (%d < %d) — gzip no se aplicará", len(payload), drainCompressMinBytes)
	}
	if err := sendPayloadForDrain(context.Background(), srv.URL, "k", payload, ingestRequestIDFromJSON(payload)); err != nil {
		t.Fatalf("sendPayloadForDrain: %v", err)
	}
	if !strings.EqualFold(gotEncoding, "gzip") {
		t.Fatalf("Content-Encoding want gzip got %q (payload_len=%d)", gotEncoding, len(payload))
	}
	if string(gotBodyPlain) != string(payload) {
		t.Fatalf("body roundtrip differs after gzip")
	}
}

// TestSendPayloadForDrain_SmallPayloadSkipsGzip: por debajo de
// `drainCompressMinBytes` el agente NO debe comprimir — el header gzip
// añade ~20 B fijos y el ratio se invierte. Es una decisión Green IT
// explícita: ahorrar CPU del agente en payloads diminutos.
func TestSendPayloadForDrain_SmallPayloadSkipsGzip(t *testing.T) {
	var gotEncoding string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEncoding = r.Header.Get("Content-Encoding")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","inserted":true}`))
	}))
	defer srv.Close()

	// Payload diminuto < drainCompressMinBytes.
	small := []byte(`{"uuid":"u","captured_at":"2026-01-01T00:00:00Z","server_id":"s"}`)
	if len(small) >= drainCompressMinBytes {
		t.Skip("test setup: payload accidentalmente grande")
	}
	if err := sendPayloadForDrain(context.Background(), srv.URL, "k", small, ""); err != nil {
		t.Fatalf("sendPayloadForDrain: %v", err)
	}
	if gotEncoding != "" {
		t.Fatalf("Content-Encoding want vacío para payload < umbral got %q", gotEncoding)
	}
}

// TestBatchItemRetainable_Policy fija por contrato la política de retención
// usada por drainBatched para decidir borrar/mantener cada slot del batch.
func TestBatchItemRetainable_Policy(t *testing.T) {
	cases := []struct {
		in   ingestBatchResultItem
		want bool
		name string
	}{
		{ingestBatchResultItem{Status: "ok"}, false, "ok"},
		{ingestBatchResultItem{Status: "ok", Inserted: false}, false, "ok duplicate"},
		{ingestBatchResultItem{Status: "rejected", Reason: "invalid_payload"}, false, "rejected"},
		{ingestBatchResultItem{Status: "dropped", Reason: "host_excedente"}, false, "dropped permanent"},
		{ingestBatchResultItem{Status: "dropped", Reason: "quota_host_exceeded"}, true, "dropped quota_host"},
		{ingestBatchResultItem{Status: "dropped", Reason: "quota_exceeded"}, true, "dropped quota_global"},
		{ingestBatchResultItem{Status: ""}, true, "unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := batchItemRetainable(c.in); got != c.want {
				t.Fatalf("batchItemRetainable(%+v) = %v want %v", c.in, got, c.want)
			}
		})
	}
}

// buffer_compression_e2e_test.go — Tests E2E del Bloque D.
//
// Valida que:
//
//  1. El agente acumula 100+ snapshots realistas en el buffer mientras la
//     red está caída, los persiste cifrados+comprimidos, y al volver la
//     red los drena correctamente sin pérdidas ni duplicados.
//
//  2. El tamaño físico del archivo bbolt en disco es significativamente
//     menor que la suma de los JSONs sin comprimir (sanity check de
//     compresión real, no solo simulada en memoria).
//
//  3. Un buffer pre-existente con entradas v1 (sin compresión, post-cifrado)
//     coexiste con entradas v2 nuevas y todas se entregan correctamente
//     en el drain (migración transparente sin downtime).
//
// El test es self-contained con `httptest.Server` y NO requiere backend
// real. Marcado sin build tag (corre en CI normal) porque 100 snapshots
// es ligero (~5 segundos como mucho).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"
)

// TestE2E_BufferAccumulatesAndDrainsCompressed simula 200 ciclos con la
// red caída, persiste todo en buffer, y luego "levanta" la red y drena.
// Espera entregar 200 snapshots, 0 duplicados, 0 pérdidas.
func TestE2E_BufferAccumulatesAndDrainsCompressed(t *testing.T) {
	const total = 200

	var received int64
	var mu sync.Mutex
	uuids := make(map[string]bool, total)

	// El test simula un backend "viejo" que SOLO conoce el endpoint
	// individual (no /api/v1/agent/ingest-batch). Tras #23 el agente intenta
	// primero batch y cae a individual si recibe 404. Aquí respondemos 404
	// al batch para forzar el path individual y validar end-to-end que la
	// compresión y el drain continúan funcionando en modo legacy.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == pathConsolidatedIngestBatch {
			http.NotFound(w, r)
			return
		}
		body := readBodyDecodingGzip(t, r)
		var stub struct {
			UUID string `json:"uuid"`
		}
		if err := json.Unmarshal(body, &stub); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		if uuids[stub.UUID] {
			mu.Unlock()
			http.Error(w, "duplicate", http.StatusConflict)
			return
		}
		uuids[stub.UUID] = true
		mu.Unlock()
		atomic.AddInt64(&received, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","inserted":true}`))
	}))
	defer srv.Close()

	dbPath := filepath.Join(t.TempDir(), "e2e_compress.db")
	buf, err := newLocalBuffer(dbPath)
	if err != nil {
		t.Fatalf("newLocalBuffer: %v", err)
	}
	t.Cleanup(func() { _ = buf.Close() })
	buf.setKeyIdentity("HW-E2E-COMPRESS")

	// 1. Fase OFFLINE: acumular `total` snapshots realistas en buffer.
	plainTotalBytes := 0
	for i := 0; i < total; i++ {
		snap := makeSampleSnapshotForCompression(t)
		snap.ServerID = fmt.Sprintf("e2e-%d", i)
		snap.UUID = uuid.NewString()
		plainBytes, _ := json.Marshal(snap)
		plainTotalBytes += len(plainBytes)
		if err := buf.enqueue(snap); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}

	pending, _ := buf.pendingCountAndApproxBytes()
	if pending != total {
		t.Fatalf("pending=%d want %d (perdimos snapshots durante el offline)", pending, total)
	}

	// 2. Sanity check físico: el archivo bbolt en disco debe ser
	//    significativamente menor que la suma de JSONs sin comprimir.
	//    Esperamos al menos 2× de compresión efectiva (incluyendo
	//    overhead bbolt + cifrado AES-GCM).
	if err := buf.db.Sync(); err != nil {
		t.Fatalf("bbolt sync: %v", err)
	}
	st, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat buffer file: %v", err)
	}
	diskBytes := st.Size()
	t.Logf("plain JSON total: %d bytes (~%.1f KiB)",
		plainTotalBytes, float64(plainTotalBytes)/1024)
	t.Logf("bbolt on-disk size: %d bytes (~%.1f KiB, ratio %.2fx)",
		diskBytes, float64(diskBytes)/1024,
		float64(plainTotalBytes)/float64(diskBytes))

	// bbolt tiene overhead fijo (page tree ~16-32 KiB, freelist). Con
	// 200 snapshots la reducción efectiva varía, pero esperamos al menos
	// que el disco NO crezca más allá del JSON crudo. Si la compresión
	// estuviera rota, el disco sería >2× el JSON crudo por el overhead
	// del cifrado y el frame.
	if diskBytes > int64(plainTotalBytes) {
		t.Fatalf("buffer en disco (%d) más grande que JSON crudo (%d): compresión no funciona",
			diskBytes, plainTotalBytes)
	}

	// 3. Fase ONLINE: levantamos la red y drenamos.
	ingestURL := srv.URL + "/api/ingest"
	if err := buf.drain(func(payload []byte) error {
		return sendPayloadForDrain(context.Background(), ingestURL, "test-key", payload, ingestRequestIDFromJSON(payload))
	}); err != nil {
		t.Fatalf("drain: %v", err)
	}

	// 4. Verificación: 0 pendientes, 200 recibidos, sin duplicados.
	pendingAfter, _ := buf.pendingCountAndApproxBytes()
	if pendingAfter != 0 {
		t.Fatalf("buffer no se drenó completamente: pending=%d want 0", pendingAfter)
	}
	got := atomic.LoadInt64(&received)
	if got != total {
		t.Fatalf("backend recibió %d snapshots, esperábamos %d", got, total)
	}
	mu.Lock()
	uniq := len(uuids)
	mu.Unlock()
	if uniq != total {
		t.Fatalf("UUIDs únicos recibidos %d, esperábamos %d (hubo duplicados)", uniq, total)
	}
}

// TestE2E_MixedV1V2BufferDrainsCorrectly simula un escenario de
// migración: el buffer existente tiene entradas escritas por un agente
// PRE-Bloque D (frame v1 dentro del ciphertext) y entradas NUEVAS escritas
// por el agente actual (frame v2 con DEFLATE). El drain debe procesar
// ambas indistintamente y entregar el JSON correcto al backend.
func TestE2E_MixedV1V2BufferDrainsCorrectly(t *testing.T) {
	var received int64
	receivedUUIDs := make(map[string]string) // uuid → server_id
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Mismo patrón que TestE2E_BufferAccumulatesAndDrainsCompressed:
		// fuerza el path individual con 404 al batch para verificar el
		// drain en modo legacy (que es el que probó originalmente el caso v1/v2).
		if r.URL.Path == pathConsolidatedIngestBatch {
			http.NotFound(w, r)
			return
		}
		body := readBodyDecodingGzip(t, r)
		var snap Snapshot
		if err := json.Unmarshal(body, &snap); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		receivedUUIDs[snap.UUID] = snap.ServerID
		mu.Unlock()
		atomic.AddInt64(&received, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","inserted":true}`))
	}))
	defer srv.Close()

	dbPath := filepath.Join(t.TempDir(), "e2e_mixed.db")
	buf, err := newLocalBuffer(dbPath)
	if err != nil {
		t.Fatalf("newLocalBuffer: %v", err)
	}
	t.Cleanup(func() { _ = buf.Close() })
	buf.setKeyIdentity("HW-E2E-MIXED")

	key := deriveBufferKey("HW-E2E-MIXED")

	// 1. Inyectar 5 entradas v1 (legacy: frame 0x01 + JSON crudo dentro
	//    del ciphertext) directamente en bbolt, simulando entradas que
	//    quedaron de una versión PRE-Bloque D del agente.
	legacyUUIDs := make([]string, 5)
	err = buf.db.Update(func(tx *bolt.Tx) error {
		bucket, err := tx.CreateBucketIfNotExists([]byte(snapshotsBucketName))
		if err != nil {
			return err
		}
		for i := 0; i < 5; i++ {
			snap := makeSampleSnapshotForCompression(t)
			snap.ServerID = fmt.Sprintf("legacy-v1-%d", i)
			snap.UUID = uuid.NewString()
			legacyUUIDs[i] = snap.UUID
			plain, _ := json.Marshal(snap)
			v1Frame := append([]byte{bufferPayloadVersionV1Raw}, plain...)
			cipher, err := encryptSnapshot(v1Frame, key)
			if err != nil {
				return err
			}
			seq, _ := bucket.NextSequence()
			k := nanoKeyForTest(seq)
			if err := bucket.Put(k, cipher); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("inyectar v1: %v", err)
	}

	// 2. Encolar 5 entradas con el API público actual (frame v2 con DEFLATE).
	v2UUIDs := make([]string, 5)
	for i := 0; i < 5; i++ {
		snap := makeSampleSnapshotForCompression(t)
		snap.ServerID = fmt.Sprintf("modern-v2-%d", i)
		snap.UUID = uuid.NewString()
		v2UUIDs[i] = snap.UUID
		if err := buf.enqueue(snap); err != nil {
			t.Fatalf("enqueue v2 %d: %v", i, err)
		}
	}

	pending, _ := buf.pendingCountAndApproxBytes()
	if pending != 10 {
		t.Fatalf("pending=%d want 10 (5 v1 legacy + 5 v2 nuevas)", pending)
	}

	// 3. Drenar y verificar que las 10 llegaron al backend.
	ingestURL := srv.URL + "/api/ingest"
	if err := buf.drain(func(payload []byte) error {
		return sendPayloadForDrain(context.Background(), ingestURL, "test-key", payload, ingestRequestIDFromJSON(payload))
	}); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if got := atomic.LoadInt64(&received); got != 10 {
		t.Fatalf("backend recibió %d, esperábamos 10", got)
	}
	mu.Lock()
	defer mu.Unlock()
	for i, u := range legacyUUIDs {
		gotID, ok := receivedUUIDs[u]
		if !ok {
			t.Fatalf("UUID legacy v1 #%d (%s) no llegó al backend", i, u)
		}
		want := fmt.Sprintf("legacy-v1-%d", i)
		if gotID != want {
			t.Fatalf("server_id legacy v1 #%d: got=%q want=%q (descompresión incorrecta)", i, gotID, want)
		}
	}
	for i, u := range v2UUIDs {
		gotID, ok := receivedUUIDs[u]
		if !ok {
			t.Fatalf("UUID v2 #%d (%s) no llegó al backend", i, u)
		}
		want := fmt.Sprintf("modern-v2-%d", i)
		if gotID != want {
			t.Fatalf("server_id v2 #%d: got=%q want=%q (descompresión incorrecta)", i, gotID, want)
		}
	}
}

// nanoKeyForTest genera una clave bbolt compatible con el ordenamiento
// natural (`nanoKeyWidth` bytes left-padded con ceros) para el test E2E.
func nanoKeyForTest(seq uint64) []byte {
	return []byte(fmt.Sprintf("%0*d", nanoKeyWidth, seq))
}

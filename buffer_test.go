package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"
)

func testSnapshot(serverID string) Snapshot {
	return Snapshot{
		UUID:            uuid.NewString(),
		Status:          "running",
		CapturedAt:      time.Now().UTC(),
		ServerID:        serverID,
		OS:              "linux",
		Architecture:    "amd64",
		CPUModel:        "test",
		HardwareVendor:  "test",
		CPUUsagePercent: 1,
		CPUCoresCount:   1,
		RAMUsedBytes:    1,
		RAMTotalBytes:   2,
	}
}

func TestEnqueueAndDrain(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "buf.db")
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	for i := 0; i < 5; i++ {
		s := testSnapshot(fmt.Sprintf("snap-%d", i))
		s.UUID = uuid.NewString()
		if err := buf.enqueue(s); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}

	var sent atomic.Int32
	if err := buf.drain(func(payload []byte) error {
		if !json.Valid(payload) {
			t.Fatal("invalid json in drain")
		}
		sent.Add(1)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if sent.Load() != 5 {
		t.Fatalf("sent=%d want 5", sent.Load())
	}
	n, err := buf.bucketKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("bucket keys=%d want 0", n)
	}
}

func TestDrainPartialFailure(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "buf.db")
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	for i := 1; i <= 5; i++ {
		s := testSnapshot(fmt.Sprintf("ordinal-%d", i))
		s.UUID = uuid.NewString()
		if err := buf.enqueue(s); err != nil {
			t.Fatal(err)
		}
	}

	var sent atomic.Int32
	drainErr := buf.drain(func(payload []byte) error {
		var snap Snapshot
		if err := json.Unmarshal(payload, &snap); err != nil {
			return err
		}
		if strings.TrimSpace(snap.ServerID) == "ordinal-3" {
			return errors.New("simulated backend failure")
		}
		sent.Add(1)
		return nil
	})
	if drainErr == nil {
		t.Fatal("expected error from sendFn on snapshot 3")
	}
	if sent.Load() != 2 {
		t.Fatalf("sent=%d want 2", sent.Load())
	}

	n, err := buf.bucketKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("remaining keys=%d want 3", n)
	}

	var seen []string
	err = buf.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(snapshotsBucketName))
		return b.ForEach(func(_, v []byte) error {
			// Bloque D: el valor en bbolt es un frame v2 (DEFLATE + magic byte)
			// posiblemente cifrado. Desenvolverlo con la API pública del buffer.
			buf.mu.Lock()
			plain, derr := buf.decodeFromDiskLocked(v)
			buf.mu.Unlock()
			if derr != nil {
				return derr
			}
			var snap Snapshot
			if err := json.Unmarshal(plain, &snap); err != nil {
				return err
			}
			seen = append(seen, snap.ServerID)
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ordinal-3", "ordinal-4", "ordinal-5"} {
		if !containsString(seen, want) {
			t.Fatalf("missing %q in %v", want, seen)
		}
	}
}

func containsString(ss []string, x string) bool {
	for _, s := range ss {
		if s == x {
			return true
		}
	}
	return false
}

func TestDrainIdempotency(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "buf.db")
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	for i := 0; i < 3; i++ {
		s := testSnapshot(fmt.Sprintf("idem-%d", i))
		s.UUID = uuid.NewString()
		if err := buf.enqueue(s); err != nil {
			t.Fatal(err)
		}
	}
	var sent atomic.Int32
	if err := buf.drain(func([]byte) error {
		sent.Add(1)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if sent.Load() != 3 {
		t.Fatalf("first drain sent=%d", sent.Load())
	}
	sent.Store(0)
	if err := buf.drain(func([]byte) error {
		sent.Add(1)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if sent.Load() != 0 {
		t.Fatalf("second drain sent=%d want 0", sent.Load())
	}
}

const testBufferMaxKeys = 200

// TestBufferCapacidad3Dias bloquea regresiones del dimensionamiento
// definido en el Bloque D (2026-05-25): tras añadir compresión-en-disco
// (DEFLATE L6), el buffer cabe en 56 MiB y cubre 3 días exactos de
// outage a 5 s/ciclo. Cambios al límite deben actualizar también:
//   - agent/AGENT.md §7.1, §9.2, §12.1 (capacidad, modo low-power, frame)
//   - docs/NETWORK_REQUIREMENTS.md (sección recursos host)
//   - CHANGELOG.md
func TestBufferCapacidad3Dias(t *testing.T) {
	if maxBufferKeys != 51_840 {
		t.Fatalf("maxBufferKeys=%d want 51840 (3 días × 86400s / 5s)", maxBufferKeys)
	}
	if maxBufferBytes != 56*1024*1024 {
		t.Fatalf("maxBufferBytes=%d want 56MiB", maxBufferBytes)
	}
}

// Versión reducida de maxBufferKeys para tests sin tag integration.
// El comportamiento de poda es idéntico — solo cambia el volumen de datos de prueba.

// runTestBufferSizeLimit verifica la poda FIFO por límite de claves; keyLimit es el tope
// efectivo (testBufferMaxKeys o maxBufferKeys en build integration).
func runTestBufferSizeLimit(t *testing.T, keyLimit int) {
	t.Helper()
	if keyLimit <= 0 {
		t.Fatal("keyLimit must be positive")
	}
	if keyLimit != maxBufferKeys {
		bufferMaxKeysTestOverride.Store(int32(keyLimit))
	}
	t.Cleanup(func() { bufferMaxKeysTestOverride.Store(0) })

	p := filepath.Join(t.TempDir(), "buf.db")
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	total := keyLimit + 100
	for i := 1; i <= total; i++ {
		s := testSnapshot(fmt.Sprintf("limit-%d", i))
		s.UUID = uuid.NewString()
		if err := buf.enqueue(s); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}
	n, err := buf.bucketKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	if n > keyLimit {
		t.Fatalf("keys=%d want <= %d", n, keyLimit)
	}
	var minSeq, maxSeq int
	first := true
	err = buf.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(snapshotsBucketName))
		return b.ForEach(func(_, v []byte) error {
			// Bloque D: desenvolver el frame v2 antes de Unmarshal.
			buf.mu.Lock()
			plain, derr := buf.decodeFromDiskLocked(v)
			buf.mu.Unlock()
			if derr != nil {
				return derr
			}
			var snap Snapshot
			if err := json.Unmarshal(plain, &snap); err != nil {
				return err
			}
			const pfx = "limit-"
			if !strings.HasPrefix(snap.ServerID, pfx) {
				return nil
			}
			seq := atoi(strings.TrimPrefix(snap.ServerID, pfx))
			if first {
				minSeq, maxSeq = seq, seq
				first = false
			} else {
				if seq < minSeq {
					minSeq = seq
				}
				if seq > maxSeq {
					maxSeq = seq
				}
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if minSeq < 101 {
		t.Fatalf("oldest kept seq=%d want >= 101 (100 entradas más antiguas podadas)", minSeq)
	}
	if maxSeq != total {
		t.Fatalf("maxSeq=%d want %d", maxSeq, total)
	}
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func TestConcurrentEnqueue(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "buf.db")
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	const goroutines = 10
	const per = 10
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func(g int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				s := testSnapshot(fmt.Sprintf("conc-%d-%d", g, i))
				s.UUID = uuid.NewString()
				if err := buf.enqueue(s); err != nil {
					t.Errorf("enqueue: %v", err)
				}
			}
		}(g)
	}
	wg.Wait()

	n, err := buf.bucketKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	if n != goroutines*per {
		t.Fatalf("keys=%d want %d", n, goroutines*per)
	}
	err = buf.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(snapshotsBucketName))
		return b.ForEach(func(_, v []byte) error {
			// Bloque D: el valor stored es ciphertext + frame v2.
			// Desenvolverlo con la API pública del buffer antes de
			// validar el JSON.
			buf.mu.Lock()
			plain, derr := buf.decodeFromDiskLocked(v)
			buf.mu.Unlock()
			if derr != nil {
				t.Errorf("decode: %v", derr)
				return nil
			}
			if !json.Valid(plain) {
				t.Error("invalid JSON value after decode")
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCorruptedEntry(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "buf.db")
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	s := testSnapshot("good-after-corrupt")
	s.UUID = uuid.NewString()
	if err := buf.enqueue(s); err != nil {
		t.Fatal(err)
	}
	if err := buf.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := bolt.Open(p, 0o600, &bolt.Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(snapshotsBucketName))
		return b.Put([]byte("00000000000000000001"), []byte("not-json{"))
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	buf, err = newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	var sent atomic.Int32
	if err := buf.drain(func(payload []byte) error {
		sent.Add(1)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if sent.Load() != 1 {
		t.Fatalf("sent=%d want 1", sent.Load())
	}
}

func TestBufferFallbackWhenLocked(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "locked.db")
	var blocker *bolt.DB
	blocker, err := bolt.Open(p, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	closeBlocker := func() {
		if blocker != nil {
			_ = blocker.Close()
			blocker = nil
		}
	}
	t.Cleanup(closeBlocker)

	bufferTestLockTimeoutNS.Store(int64(400 * time.Millisecond))
	t.Cleanup(func() { bufferTestLockTimeoutNS.Store(0) })
	bufferTestRetryIntervalNS.Store(int64(50 * time.Millisecond))
	t.Cleanup(func() { bufferTestRetryIntervalNS.Store(0) })

	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })
	if buf.db != nil {
		t.Fatal("expected nil db while external lock held")
	}

	s1 := testSnapshot("mem-1")
	s1.UUID = uuid.NewString()
	if err := buf.enqueue(s1); err != nil {
		t.Fatal(err)
	}
	nDisk, _ := buf.bucketKeyCount()
	if nDisk != 0 {
		t.Fatalf("disk keys=%d want 0 (memory fallback)", nDisk)
	}

	closeBlocker()
	time.Sleep(60 * time.Millisecond)

	s2 := testSnapshot("mem-2")
	s2.UUID = uuid.NewString()
	if err := buf.enqueue(s2); err != nil {
		t.Fatal(err)
	}
	nDisk2, _ := buf.bucketKeyCount()
	if nDisk2 < 1 {
		t.Fatalf("expected snapshots flushed to disk after lock released, got keys=%d", nDisk2)
	}
}

func TestBufferRecreatesAfterDeletion(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "recreate.db")
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	for i := 0; i < 3; i++ {
		s := testSnapshot(fmt.Sprintf("pre-%d", i))
		s.UUID = uuid.NewString()
		if err := buf.enqueue(s); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	s4 := testSnapshot("post-delete")
	s4.UUID = uuid.NewString()
	if err := buf.enqueue(s4); err != nil {
		t.Fatal(err)
	}
	n, err := buf.bucketKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("bucket keys=%d want 1 tras recrear (solo snapshot post-borrado)", n)
	}
}

func TestEnqueueHandlesDiskFull(t *testing.T) {
	p := filepath.Join(t.TempDir(), "enospc.db")
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	old := bufferBoltUpdate
	bufferBoltUpdate = func(db *bolt.DB, fn func(*bolt.Tx) error) error {
		return syscall.ENOSPC
	}
	t.Cleanup(func() { bufferBoltUpdate = old })

	s := testSnapshot("nospace")
	s.UUID = uuid.NewString()
	if err := buf.enqueue(s); err != nil {
		t.Fatal(err)
	}
	n, err := buf.bucketKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("disk keys=%d want 0 after ENOSPC fallback", n)
	}
	npend, _ := buf.pendingCountAndApproxBytes()
	if npend < 1 {
		t.Fatalf("expected snapshot in memory fallback, pending=%d", npend)
	}
	if bufferLastDiskFreeBytesForTest.Load() == 0 {
		t.Fatal("expected disk_free_bytes diagnostic to be recorded for tests")
	}
}

func TestBufferHandlesCorruption(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "corrupt.db")
	if err := os.WriteFile(p, []byte("not-a-valid-bbolt\x00\x01\x02"), 0o600); err != nil {
		t.Fatal(err)
	}
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })
	if buf.db == nil {
		t.Fatal("expected operational buffer after corruption recovery")
	}
	var found bool
	dir := filepath.Dir(p)
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if strings.Contains(filepath.Base(path), ".corrupted.") {
			found = true
		}
		return nil
	})
	if !found {
		t.Fatal("expected renamed .corrupted.* file beside buffer path")
	}
	s := testSnapshot("after-corrupt-open")
	s.UUID = uuid.NewString()
	if err := buf.enqueue(s); err != nil {
		t.Fatal(err)
	}
	n, err := buf.bucketKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("bucket keys=%d want 1", n)
	}
}

func TestBufferPathFallbackHierarchy(t *testing.T) {
	// No t.Parallel: muta defaultBufferDBPath y bufferPathCandidatesHook.
	t.Cleanup(func() { bufferPathCandidatesHook = nil })
	base := t.TempDir()
	// Padre no escribible: fichero en lugar de directorio (válido también como root).
	blocker := filepath.Join(base, "notadir")
	if err := os.WriteFile(blocker, []byte("x"), 0o444); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(blocker, "buffer.db")
	goodDir := filepath.Join(base, "writable")
	if err := os.MkdirAll(goodDir, 0o750); err != nil {
		t.Fatal(err)
	}
	goodPath := filepath.Join(goodDir, "buffer.db")

	bufferPathCandidatesHook = func() []string { return []string{badPath, goodPath} }
	t.Cleanup(func() { bufferPathCandidatesHook = nil })

	got := resolveBufferPath()
	if got != goodPath {
		t.Fatalf("resolveBufferPath=%q want %q", got, goodPath)
	}

	onlyBad := filepath.Join(blocker, "other.db")
	bufferPathCandidatesHook = func() []string { return []string{onlyBad} }
	got2 := resolveBufferPath()
	if got2 != "" {
		t.Fatalf("resolveBufferPath with no writable=%q want empty", got2)
	}
	bufferPathCandidatesHook = nil

	oldDefault := defaultBufferDBPath
	defaultBufferDBPath = ""
	t.Cleanup(func() { defaultBufferDBPath = oldDefault })

	buf, err := newLocalBuffer("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })
	if buf.db != nil {
		t.Fatal("expected memory-only buffer when resolve returns empty")
	}
	s := testSnapshot("mem-only-path")
	s.UUID = uuid.NewString()
	if err := buf.enqueue(s); err != nil {
		t.Fatal(err)
	}
}

func TestBufferDrainedOnStartup(t *testing.T) {
	// Tras #23, `startupBufferPendingDrain` invoca primero el endpoint batch.
	// Manejamos ambas rutas: la batch responde con la shape correcta y la
	// individual queda como fallback testeado en otros lados.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == pathConsolidatedIngestBatch {
			body := readBodyDecodingGzip(t, r)
			var env struct {
				Batch []json.RawMessage `json:"batch"`
			}
			_ = json.Unmarshal(body, &env)
			results := make([]ingestBatchResultItem, 0, len(env.Batch))
			for _, raw := range env.Batch {
				var stub struct {
					UUID string `json:"uuid"`
				}
				_ = json.Unmarshal(raw, &stub)
				results = append(results, ingestBatchResultItem{UUID: stub.UUID, Status: "ok", Inserted: true})
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(ingestBatchResponse{Results: results})
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","inserted":true}`))
	}))
	defer srv.Close()
	ingestURL := srv.URL + "/api/ingest"

	p := filepath.Join(t.TempDir(), "startup.db")
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	for i := 0; i < 5; i++ {
		s := testSnapshot(fmt.Sprintf("pend-%d", i))
		s.UUID = uuid.NewString()
		if err := buf.enqueue(s); err != nil {
			t.Fatal(err)
		}
	}
	n0, _ := buf.pendingCountAndApproxBytes()
	if n0 != 5 {
		t.Fatalf("pending=%d want 5", n0)
	}

	startupBufferPendingDrain(context.Background(), buf, ingestURL, newAgentTokenManager("test-key"))

	n1, _ := buf.pendingCountAndApproxBytes()
	if n1 != 0 {
		t.Fatalf("after startup drain pending=%d want 0", n1)
	}
}

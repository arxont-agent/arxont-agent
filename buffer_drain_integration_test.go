//go:build integration

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"github.com/google/uuid"
)

// TestBufferDrainFull verifica que el drain procesa el buffer al máximo de
// capacidad (`maxBufferKeys`) sin perder ningún snapshot, sin duplicados,
// y dejando el buffer en cero. Tras el Bloque D (compresión-en-disco) el
// tope efectivo es 51 840 snapshots / 56 MiB (3 días a 5 s).
func TestBufferDrainFull(t *testing.T) {
	if testing.Short() {
		t.Skip("test lento, requiere suite integration")
	}
	const total = maxBufferKeys
	var mu sync.Mutex
	received := make([]string, 0, total)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var stub struct {
			UUID string `json:"uuid"`
		}
		_ = json.NewDecoder(r.Body).Decode(&stub)
		mu.Lock()
		received = append(received, stub.UUID)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","inserted":true}`))
	}))
	defer srv.Close()
	ingestURL := srv.URL + "/api/ingest"

	p := filepath.Join(t.TempDir(), "drain_full.db")
	buf, err := newLocalBuffer(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	for i := 0; i < total; i++ {
		s := testSnapshot(fmt.Sprintf("bulk-%d", i))
		s.UUID = uuid.NewString()
		if err := buf.enqueue(s); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}
	n, _ := buf.pendingCountAndApproxBytes()
	if n != total {
		t.Fatalf("pending=%d want %d", n, total)
	}

	if err := buf.drain(func(payload []byte) error {
		return sendPayloadForDrain(context.Background(), ingestURL, "test-key", payload, ingestRequestIDFromJSON(payload))
	}); err != nil {
		t.Fatalf("drain: %v", err)
	}
	nAfter, _ := buf.pendingCountAndApproxBytes()
	if nAfter != 0 {
		t.Fatalf("after drain pending=%d want 0", nAfter)
	}
	mu.Lock()
	got := len(received)
	mu.Unlock()
	if got != total {
		t.Fatalf("received=%d want %d", got, total)
	}
	for i := 1; i < len(received); i++ {
		if received[i] == received[i-1] {
			t.Fatalf("duplicate uuid at index %d", i)
		}
	}
}

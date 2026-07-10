package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestDrainSkipsDroppedEntries — localBuffer.drain + sendPayloadForDrain: dropped no borra entradas.
func TestDrainSkipsDroppedEntries(t *testing.T) {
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

	ingestURL := srv.URL + "/api/ingest"
	apiKey := "drain-test-key"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)

	buf := newCycleTestBuffer(t)
	for i := 0; i < 3; i++ {
		s := testSnapshot("drain-dropped")
		s.UUID = fmt.Sprintf("uuid-dropped-%d", i)
		if err := buf.enqueue(s); err != nil {
			t.Fatal(err)
		}
	}

	err := buf.drain(func(payload []byte) error {
		return sendPayloadForDrain(ctx, ingestURL, apiKey, payload, ingestRequestIDFromJSON(payload))
	})
	if err == nil {
		t.Fatal("expected error from sendPayloadForDrain on dropped")
	}

	assertBufferCount(t, buf, 3)
}

// TestDrainClearsOKEntries — drain con status ok elimina las 3 entradas.
func TestDrainClearsOKEntries(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/ingest" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok", "inserted": true,
		})
	}))
	t.Cleanup(srv.Close)

	ingestURL := srv.URL + "/api/ingest"
	apiKey := "drain-ok-key"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)

	buf := newCycleTestBuffer(t)
	for i := 0; i < 3; i++ {
		s := testSnapshot("drain-ok")
		s.UUID = fmt.Sprintf("uuid-ok-%d", i)
		if err := buf.enqueue(s); err != nil {
			t.Fatal(err)
		}
	}

	if err := buf.drain(func(payload []byte) error {
		return sendPayloadForDrain(ctx, ingestURL, apiKey, payload, ingestRequestIDFromJSON(payload))
	}); err != nil {
		t.Fatal(err)
	}

	assertBufferEmpty(t, buf)
}

// TestShutdownWithDroppedResponse — performAgentGracefulShutdown: dropped encola snapshot final (main_runtime.go).
func TestShutdownWithDroppedResponse(t *testing.T) {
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

	buf := newCycleTestBuffer(t)
	snap := cycleTestSnapshot()
	coll := &stubCollector{snap: snap}

	performAgentGracefulShutdown(coll, buf, agentRunConfig{
		ingestURL:    srv.URL + "/api/ingest",
		tokenManager: newAgentTokenManager("shutdown-key"),
		hardwareID:   "hw-cycle-test",
	})

	assertBufferCount(t, buf, 1)
}

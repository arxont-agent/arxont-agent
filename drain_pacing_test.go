package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestResolveDrainBatchPace_Default(t *testing.T) {
	t.Setenv(drainBatchPaceEnvVar, "")
	if got := resolveDrainBatchPace(); got != defaultDrainBatchPace {
		t.Fatalf("got %v want %v", got, defaultDrainBatchPace)
	}
}

func TestResolveDrainBatchPace_Custom(t *testing.T) {
	t.Setenv(drainBatchPaceEnvVar, "500ms")
	if got := resolveDrainBatchPace(); got != 500*time.Millisecond {
		t.Fatalf("got %v", got)
	}
}

func TestDrainPaceBetweenBatches_Sleeps(t *testing.T) {
	t.Setenv(drainBatchPaceEnvVar, "50ms")
	start := time.Now()
	if err := drainPaceBetweenBatches(context.Background()); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 45*time.Millisecond {
		t.Fatalf("expected sleep, elapsed=%v", elapsed)
	}
}

func TestDoBatchPostOnce_429ReturnsRetryAfter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "90")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("rate limited"))
	}))
	t.Cleanup(srv.Close)

	_, _, err := doBatchPostOnce(context.Background(), srv.URL, "k", []byte(`{"batch":[]}`), "")
	var he *postHTTPError
	if !errors.As(err, &he) {
		t.Fatalf("expected postHTTPError, got %v", err)
	}
	if he.status != http.StatusTooManyRequests {
		t.Fatalf("status=%d", he.status)
	}
	if he.retryAfter != 90*time.Second {
		t.Fatalf("retryAfter=%v", he.retryAfter)
	}
}

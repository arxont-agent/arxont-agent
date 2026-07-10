package main

import (
	"encoding/json"
	"runtime"
	"testing"
)

func TestProcessTelemetrySerializesNumThreadsAndTCP(t *testing.T) {
	t.Parallel()
	pt := ProcessTelemetry{
		PID:            42,
		Name:           "nginx",
		NumThreads:     8,
		TCPConnections: 12,
	}
	raw, err := json.Marshal(pt)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["num_threads"] != float64(8) {
		t.Fatalf("num_threads=%v want 8", m["num_threads"])
	}
	if m["tcp_connections"] != float64(12) {
		t.Fatalf("tcp_connections=%v want 12", m["tcp_connections"])
	}
}

func TestWindowsTCPConnectionsSentinel(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("solo en Windows")
	}
	pt := ProcessTelemetry{TCPConnections: -1}
	raw, err := json.Marshal(pt)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(raw) {
		t.Fatal("invalid json")
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if m["tcp_connections"] != float64(-1) {
		t.Fatalf("tcp_connections=%v want -1", m["tcp_connections"])
	}
}

// TestWindowsTCPConnectionsValue documents el sentinel -1 usado en collector_windows.
func TestWindowsTCPConnectionsValue(t *testing.T) {
	const want = int32(-1)
	pt := ProcessTelemetry{TCPConnections: want}
	if pt.TCPConnections != -1 {
		t.Fatalf("sentinel=%d want -1", pt.TCPConnections)
	}
}

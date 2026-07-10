package main

import (
	"testing"
	"time"
)

func TestRecordEphemeralProcess_microPollingSimulation(t *testing.T) {
	// Simula aparición de un PID nuevo entre dos ticks del micro-polling.
	prev := map[int32]struct{}{100: {}}
	pid := int32(4242)
	if _, seen := prev[pid]; seen {
		t.Fatal("PID no debería existir en el set anterior")
	}
	RecordEphemeralProcess(pid, "fast-worker", "/usr/bin/fast-worker", time.Now().UTC())
	prev[pid] = struct{}{}

	taken := TakeEphemeralProcessesForInventory()
	if len(taken) != 1 {
		t.Fatalf("buffer len: got %d want 1", len(taken))
	}
	if taken[0].PID != pid || taken[0].Name != "fast-worker" {
		t.Fatalf("entry: %+v", taken[0])
	}
	item := ephemeralToInventoryItem(taken[0])
	if item.Name != "fast-worker" || item.ExecutablePath != "/usr/bin/fast-worker" {
		t.Fatalf("inventory item: %+v", item)
	}
	if len(TakeEphemeralProcessesForInventory()) != 0 {
		t.Fatal("buffer should be empty after take")
	}
}

func TestEphemeralBufferMaxLen(t *testing.T) {
	for i := 0; i < ephemeralBufferMaxLen+5; i++ {
		RecordEphemeralProcess(int32(i), "p", "/bin/p", time.Now().UTC())
	}
	ephemeralMu.Lock()
	n := len(ephemeralBuffer)
	ephemeralMu.Unlock()
	if n != ephemeralBufferMaxLen {
		t.Fatalf("len %d want %d", n, ephemeralBufferMaxLen)
	}
	_ = TakeEphemeralProcessesForInventory()
}

func TestEphemeralToInventoryItem_discardsPIDPlaceholderName(t *testing.T) {
	item := ephemeralToInventoryItem(EphemeralProcess{
		Name: "pid-625206",
		PID:  625206,
		Path: "[unknown]",
	})
	if inventoryItemValid(item) {
		t.Fatalf("pid placeholder must not produce valid inventory item: %+v", item)
	}
	if item.Name != "" || item.ExecutablePath != "" {
		t.Fatalf("expected empty item, got %+v", item)
	}
	merged := mergeInventoryItem(nil, item)
	if len(merged) != 0 {
		t.Fatal("mergeInventoryItem must not append pid placeholder entry")
	}
}

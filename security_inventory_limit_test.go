package main

import (
	"testing"
)

func TestTruncateInventoryItems(t *testing.T) {
	t.Parallel()
	items := make([]ProcessInventoryItem, 1000)
	for i := range items {
		items[i] = ProcessInventoryItem{
			Name:           string(rune('a' + (i % 26))),
			ExecutablePath: "/bin/p",
			ExecutableHash: "h",
		}
	}
	out := truncateInventoryItems(items, maxInventoryProcesses)
	if len(out) != maxInventoryProcesses {
		t.Fatalf("len=%d want %d", len(out), maxInventoryProcesses)
	}
	for i := 1; i < len(out); i++ {
		if out[i-1].Name > out[i].Name {
			t.Fatalf("not sorted by name: %q > %q", out[i-1].Name, out[i].Name)
		}
	}
}

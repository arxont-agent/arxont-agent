package main

import (
	"testing"
	"time"
)

func TestCPUThrottleLogFieldsNewInterval(t *testing.T) {
	old := 5 * time.Second
	newInt := 10 * time.Second
	fields := cpuThrottleLogFields(old, newInt)
	if fields["old_interval"] != old.String() {
		t.Fatalf("old_interval: got %v", fields["old_interval"])
	}
	if fields["new_interval"] != newInt.String() {
		t.Fatalf("new_interval: got %v want %s", fields["new_interval"], newInt.String())
	}
	if fields["new_interval"] == fields["old_interval"] {
		t.Fatal("new_interval must differ from old_interval when throttle doubles")
	}
}

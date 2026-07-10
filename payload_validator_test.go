package main

import (
	"strings"
	"testing"
	"time"
)

func baseSnapshot() Snapshot {
	return Snapshot{
		UUID:       "uuid-1",
		ServerID:   "srv-1",
		HardwareID: "hw123456",
		OS:         "linux",
		Architecture: "amd64",
		CPUModel:   "Intel",
		CapturedAt: time.Now().UTC(),
	}
}

func TestValidateCollectedPayload_RejectsLongServerID(t *testing.T) {
	t.Parallel()
	s := baseSnapshot()
	s.ServerID = strings.Repeat("a", maxServerIDLen+1)
	if err := validateCollectedPayload(&s); err == nil {
		t.Fatal("expected error for long server_id")
	}
}

func TestValidateCollectedPayload_TruncatesCPUModel(t *testing.T) {
	t.Parallel()
	s := baseSnapshot()
	s.CPUModel = strings.Repeat("x", maxCPUModelLen+10)
	if err := validateCollectedPayload(&s); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(s.CPUModel) != maxCPUModelLen {
		t.Fatalf("cpu_model len: got %d want %d", len(s.CPUModel), maxCPUModelLen)
	}
}

func TestValidateCollectedPayload_RejectsShortHardwareID(t *testing.T) {
	t.Parallel()
	s := baseSnapshot()
	s.HardwareID = "short"
	if err := validateCollectedPayload(&s); err == nil {
		t.Fatal("expected error for short hardware_id")
	}
}

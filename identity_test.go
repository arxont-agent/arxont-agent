package main

import (
	"context"
	"strings"
	"testing"
)

func TestGetOrCreateHardwareID_PrefersCloudOverMachineID(t *testing.T) {
	const want = "GCP-abcdef0123456789"
	oldHook := cloudProviderHardwareIDForTest
	cloudProviderHardwareIDForTest = func(context.Context) string { return want }
	t.Cleanup(func() { cloudProviderHardwareIDForTest = oldHook })

	got, err := getOrCreateHardwareID()
	if err != nil {
		t.Fatalf("getOrCreateHardwareID: %v", err)
	}
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if strings.HasPrefix(got, "MID-") {
		t.Fatal("expected cloud id, got machine-id fallback")
	}
}

func TestGetOrCreateHardwareID_FallsBackToMachineID(t *testing.T) {
	oldHook := cloudProviderHardwareIDForTest
	cloudProviderHardwareIDForTest = func(context.Context) string { return "" }
	t.Cleanup(func() { cloudProviderHardwareIDForTest = oldHook })

	platformID := platformStableHardwareID()
	if platformID == "" {
		t.Skip("sin fuente machine-id en este entorno")
	}
	if !strings.HasPrefix(platformID, "MID-") {
		t.Fatalf("unexpected platform id format: %q", platformID)
	}

	got, err := getOrCreateHardwareID()
	if err != nil {
		t.Fatalf("getOrCreateHardwareID: %v", err)
	}
	if got != platformID {
		t.Fatalf("got %q want platform stable %q", got, platformID)
	}
}

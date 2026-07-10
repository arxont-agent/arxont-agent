//go:build linux

package main

import "testing"

func TestPlatformStableHardwareIDDeterministic(t *testing.T) {
	t.Parallel()
	a := platformStableHardwareID()
	if a == "" {
		t.Skip("sin /etc/machine-id en este entorno")
	}
	if b := platformStableHardwareID(); b != a {
		t.Fatalf("hardware estable: %q vs %q", a, b)
	}
}

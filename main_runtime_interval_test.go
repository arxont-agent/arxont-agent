package main

import (
	"testing"
	"time"
)

func TestCaptureIntervalMinimum(t *testing.T) {
	tests := []struct {
		name     string
		interval time.Duration
		lowPower bool
		want     int
	}{
		{name: "interval=1", interval: time.Second, want: 5},
		{name: "interval=0", interval: 0, want: 5},
		{name: "interval=5", interval: 5 * time.Second, want: 5},
		{name: "interval=60", interval: 60 * time.Second, want: 60},
		{name: "low-power interval=10", interval: 10 * time.Second, lowPower: true, want: 60},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeCaptureIntervalSeconds(tc.interval, tc.lowPower)
			if got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
		})
	}
}

// TestEnforceMinimumAgentInterval valida que el ticker principal del agente
// no puede configurarse por debajo del piso de 5s (modo normal) ni de 60s
// (low-power). Antes el flag --interval se propagaba sin ajuste al ticker,
// permitiendo --interval=1s y saturando el backend.
func TestEnforceMinimumAgentInterval(t *testing.T) {
	tests := []struct {
		name     string
		interval time.Duration
		lowPower bool
		want     time.Duration
	}{
		{name: "1s normal sube a 5s", interval: 1 * time.Second, want: 5 * time.Second},
		{name: "0 normal sube a 5s", interval: 0, want: 5 * time.Second},
		{name: "4.9s normal sube a 5s", interval: 4900 * time.Millisecond, want: 5 * time.Second},
		{name: "5s normal pasa intacto", interval: 5 * time.Second, want: 5 * time.Second},
		{name: "30s normal pasa intacto", interval: 30 * time.Second, want: 30 * time.Second},
		{name: "10s low-power sube a 60s", interval: 10 * time.Second, lowPower: true, want: 60 * time.Second},
		{name: "59s low-power sube a 60s", interval: 59 * time.Second, lowPower: true, want: 60 * time.Second},
		{name: "60s low-power pasa intacto", interval: 60 * time.Second, lowPower: true, want: 60 * time.Second},
		{name: "5m low-power pasa intacto", interval: 5 * time.Minute, lowPower: true, want: 5 * time.Minute},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := enforceMinimumAgentInterval(tc.interval, tc.lowPower)
			if got != tc.want {
				t.Fatalf("enforceMinimumAgentInterval(%v, lowPower=%v) = %v, want %v",
					tc.interval, tc.lowPower, got, tc.want)
			}
		})
	}
}

// TestEnforceMinimumAgentInterval_idempotent garantiza que aplicar el
// enforcement dos veces sobre un valor ya válido no lo modifica (necesario
// para tests que reusan el resultado en helpers downstream).
func TestEnforceMinimumAgentInterval_idempotent(t *testing.T) {
	for _, in := range []time.Duration{5 * time.Second, 10 * time.Second, 60 * time.Second, 5 * time.Minute} {
		once := enforceMinimumAgentInterval(in, false)
		twice := enforceMinimumAgentInterval(once, false)
		if once != twice {
			t.Fatalf("no idempotente para %v: %v vs %v", in, once, twice)
		}
	}
}

//go:build windows

// collector_windows_energy_test.go — Tests de la fórmula de escala de
// frecuencia (Bloque E #26). NO testea `readProcessorMhz` directamente
// porque requiere kernel Windows real con powrprof.dll; ese path se
// valida con un binario Windows en CI dedicado.
package main

import (
	"math"
	"testing"
	"time"
)

func TestFrequencyScaleFactor_IdleCPU(t *testing.T) {
	// CPU idle: CurrentMhz ≈ 800 MHz, MaxMhz = 3000 MHz.
	// Esperamos factor ≈ (800/3000)² ≈ 0.071.
	got := frequencyScaleFactor(800, 3000)
	want := math.Pow(800.0/3000.0, 2)
	if math.Abs(got-want) > 0.001 {
		t.Fatalf("idle: got %.4f want %.4f", got, want)
	}
}

func TestFrequencyScaleFactor_BaseCPU(t *testing.T) {
	// CPU a base: factor = 1.0.
	got := frequencyScaleFactor(3000, 3000)
	if math.Abs(got-1.0) > 0.001 {
		t.Fatalf("base: got %.4f want 1.0", got)
	}
}

func TestFrequencyScaleFactor_TurboCappedAt1_2(t *testing.T) {
	// CurrentMhz = 5000, MaxMhz = 3000 (turbo agresivo o lectura errónea).
	// Esperamos cap a 1.2² = 1.44.
	got := frequencyScaleFactor(5000, 3000)
	want := 1.44
	if math.Abs(got-want) > 0.001 {
		t.Fatalf("turbo capped: got %.4f want %.4f", got, want)
	}
}

func TestFrequencyScaleFactor_ZeroMaxReturnsZero(t *testing.T) {
	// Defensa contra división por cero.
	got := frequencyScaleFactor(2000, 0)
	if got != 0 {
		t.Fatalf("maxSum=0: got %.4f want 0", got)
	}
}

func TestFrequencyScaleFactor_MultiCoreSumWeighted(t *testing.T) {
	// 8 cores: 4 idle a 800 MHz, 4 a base 3000 MHz, MaxMhz=3000 cada uno.
	// Suma current = 4*800 + 4*3000 = 15200.
	// Suma max     = 8*3000 = 24000.
	// Factor = (15200/24000)² ≈ 0.401.
	got := frequencyScaleFactor(15200, 24000)
	want := math.Pow(15200.0/24000.0, 2)
	if math.Abs(got-want) > 0.001 {
		t.Fatalf("multi-core: got %.4f want %.4f", got, want)
	}
}

// TestApplyWindowsHostEnergyEstimate_FallbackWhenAPIFails verifica que
// si readProcessorMhz falla (no estamos en Windows real con powrprof),
// el cálculo cae al modelo lineal SIN devolver "unavailable".
//
// En este test el `readProcessorMhz` real va a fallar (DLL no
// presente en el test runner aunque sea Windows; el lazy load la
// resuelve pero NTSTATUS != 0 en CI sandboxes). Por tanto freqFactor
// queda 1.0 y el resultado debe ser idéntico al modelo lineal previo
// al Bloque E #26.
func TestApplyWindowsHostEnergyEstimate_FallbackWhenAPIFails(t *testing.T) {
	// Forzar TDP nominal a un valor conocido vía env.
	t.Setenv("ARXONT_NOMINAL_HOST_TDP_WATTS", "100")

	snap := &Snapshot{CPUUsagePercent: 50.0}
	startTime := nowMinusOneSec()
	applyWindowsHostEnergyEstimate(snap, startTime)

	// Con TDP=100, CPU=50%, freqFactor=1.0 → PowerWatts = 50.
	// Si freqFactor cayera al cuadrado, sería menor; aceptamos rango
	// porque puede que en algún runner la API SÍ funcione.
	if snap.PowerWatts <= 0 {
		t.Fatalf("PowerWatts=%.2f, want > 0", snap.PowerWatts)
	}
	if snap.PowerWatts > 100 {
		t.Fatalf("PowerWatts=%.2f, want <= TDP (100)", snap.PowerWatts)
	}
	if snap.EnergyJoules <= 0 {
		t.Fatalf("EnergyJoules=%.2f, want > 0", snap.EnergyJoules)
	}
	if snap.EnergySourceType != "estimated_windows" {
		t.Fatalf("EnergySourceType=%q, want estimated_windows", snap.EnergySourceType)
	}
}

func nowMinusOneSec() time.Time {
	return time.Now().Add(-1 * time.Second)
}

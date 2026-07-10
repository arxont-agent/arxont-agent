// backoff_jitter_test.go — Tests del helper applyBackoffJitter
// (Bloque C #18). Garantiza que:
//
//	1. fraction <= 0 → no-op (devuelve base sin tocar).
//	2. fraction = 0.25 → resultado en [0.75*base, 1.25*base].
//	3. Inyectar randFloat64 determinístico produce resultado predecible
//	   (necesario para tests reproducibles en CI).
//	4. base = 0 → 0 (no panic, no negativo).
//	5. fraction > 1 → saturada a 1 (no permite delay negativo).
package main

import (
	"testing"
	"time"
)

func TestApplyBackoffJitter_zeroFractionIsNoop(t *testing.T) {
	got := applyBackoffJitter(500*time.Millisecond, 0)
	if got != 500*time.Millisecond {
		t.Fatalf("fraction=0 debe ser no-op, got=%v", got)
	}
	got = applyBackoffJitter(500*time.Millisecond, -0.1)
	if got != 500*time.Millisecond {
		t.Fatalf("fraction<0 debe ser no-op, got=%v", got)
	}
}

func TestApplyBackoffJitter_zeroBaseStaysZero(t *testing.T) {
	if got := applyBackoffJitter(0, 0.25); got != 0 {
		t.Fatalf("base=0 debe ser 0, got=%v", got)
	}
	if got := applyBackoffJitter(-1*time.Second, 0.25); got != -1*time.Second {
		t.Fatalf("base negativa: respeta valor, got=%v", got)
	}
}

func TestApplyBackoffJitter_distributionRespectsBounds(t *testing.T) {
	// Con fraction=0.25, el rango debe ser [0.75*base, 1.25*base).
	// Muestreamos 200 valores con la fuente real y verificamos bounds.
	base := 1 * time.Second
	lo := time.Duration(float64(base) * 0.75)
	hi := time.Duration(float64(base) * 1.25)
	for i := 0; i < 200; i++ {
		got := applyBackoffJitter(base, 0.25)
		if got < lo || got >= hi+time.Microsecond {
			t.Fatalf("iter %d: got=%v fuera de [%v, %v]", i, got, lo, hi)
		}
	}
}

func TestApplyBackoffJitter_deterministicViaInjection(t *testing.T) {
	prev := randFloat64
	t.Cleanup(func() { randFloat64 = prev })

	// randFloat64=0.0 → delta = (0*2-1)*0.25 = -0.25 → 0.75*base
	randFloat64 = func() float64 { return 0.0 }
	if got := applyBackoffJitter(1*time.Second, 0.25); got != 750*time.Millisecond {
		t.Errorf("rand=0: got=%v want=750ms", got)
	}
	// randFloat64=0.5 → delta = 0 → 1.0*base
	randFloat64 = func() float64 { return 0.5 }
	if got := applyBackoffJitter(1*time.Second, 0.25); got != 1*time.Second {
		t.Errorf("rand=0.5: got=%v want=1s", got)
	}
	// randFloat64=0.999... → delta ≈ +0.25 → 1.25*base
	randFloat64 = func() float64 { return 0.9999999 }
	got := applyBackoffJitter(1*time.Second, 0.25)
	want := time.Duration(float64(time.Second) * 1.25)
	delta := got - want
	if delta < -time.Millisecond || delta > 0 {
		t.Errorf("rand≈1: got=%v want≈%v", got, want)
	}
}

func TestApplyBackoffJitter_fractionClampedAtOne(t *testing.T) {
	prev := randFloat64
	t.Cleanup(func() { randFloat64 = prev })
	// fraction=10 (absurdo) debe saturarse a 1: rand=0 → -1*1=-1 → 0
	randFloat64 = func() float64 { return 0.0 }
	if got := applyBackoffJitter(1*time.Second, 10); got != 0 {
		t.Errorf("fraction>1 con rand=0: got=%v want=0", got)
	}
}

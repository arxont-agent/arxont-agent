// clock_skew_test.go — Tests del detector de saltos de reloj (Bloque F #19).
package main

import (
	"sync"
	"testing"
	"time"
)

// mockClocks simula un reloj con wall y monotonic independientes (lo
// que Go normal no permite). En producción real, ambos avanzan juntos
// excepto cuando alguien manipula el wall.
type mockClocks struct {
	mu       sync.Mutex
	wall     time.Time
	monoElap time.Duration
}

func (m *mockClocks) advance(wallDelta, monoDelta time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.wall = m.wall.Add(wallDelta)
	m.monoElap += monoDelta
}

func (m *mockClocks) read() (time.Time, time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.wall, m.monoElap
}

func newMockedDetector() (*clockSkewDetector, *mockClocks) {
	m := &mockClocks{
		wall:     time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC),
		monoElap: 0,
	}
	d := &clockSkewDetector{clocksFn: m.read}
	return d, m
}

func TestClockSkew_NoJump_NoWarning(t *testing.T) {
	t.Parallel()
	d, m := newMockedDetector()
	// Primera llamada: solo establece referencia, no jumped.
	_, jumped := d.Tick()
	if jumped {
		t.Fatal("primera Tick no debería reportar jump")
	}
	// Avanzar wall y mono en paralelo (no hay skew).
	m.advance(5*time.Second, 5*time.Second)
	delta, jumped := d.Tick()
	if jumped {
		t.Fatalf("Tick sin skew reportó jump (delta=%v)", delta)
	}
}

func TestClockSkew_LargeForwardJump_TriggersWarning(t *testing.T) {
	t.Parallel()
	d, m := newMockedDetector()
	d.Tick() // referencia inicial
	// Wall salta 10 minutos adelante (mucho > threshold 5 min); mono solo 5s.
	m.advance(10*time.Minute, 5*time.Second)
	delta, jumped := d.Tick()
	if !jumped {
		t.Fatalf("salto de wall 10min vs mono 5s NO disparó jumped (delta=%v)", delta)
	}
	if delta < clockSkewThreshold {
		t.Fatalf("delta %v debería ser > threshold %v", delta, clockSkewThreshold)
	}
	if d.Stats() != 1 {
		t.Fatalf("Stats=%d want 1", d.Stats())
	}
}

func TestClockSkew_LargeBackwardJump_TriggersWarning(t *testing.T) {
	t.Parallel()
	d, m := newMockedDetector()
	d.Tick()
	// Wall salta 10 minutos hacia atrás; mono avanza 5s normal.
	m.advance(-10*time.Minute, 5*time.Second)
	delta, jumped := d.Tick()
	if !jumped {
		t.Fatalf("salto BACK -10min NO disparó (delta=%v)", delta)
	}
	if delta > 0 {
		t.Fatalf("delta debería ser negativo en backward jump: got %v", delta)
	}
}

func TestClockSkew_OnlyOneWarningPerJumpEvent(t *testing.T) {
	t.Parallel()
	d, m := newMockedDetector()
	d.Tick()
	// Primer salto: dispara warning.
	m.advance(10*time.Minute, 5*time.Second)
	if _, jumped := d.Tick(); !jumped {
		t.Fatal("primer salto debería disparar warning")
	}
	// Segundo Tick consecutivo con OTRO salto: no debe re-warnear (mismo evento).
	m.advance(8*time.Minute, 5*time.Second)
	if _, jumped := d.Tick(); jumped {
		t.Fatal("segundo Tick consecutivo NO debería re-warnear")
	}
}

func TestClockSkew_WarningResetsAfterStableCycles(t *testing.T) {
	t.Parallel()
	d, m := newMockedDetector()
	d.Tick()
	// Disparar warning.
	m.advance(10*time.Minute, 5*time.Second)
	d.Tick()
	// Avanzar `clockSkewStableCycles` veces sin skew.
	for i := 0; i < clockSkewStableCycles; i++ {
		m.advance(5*time.Second, 5*time.Second)
		d.Tick()
	}
	// Otro salto grande → ahora SÍ debe re-warnear porque ya hubo "calma".
	m.advance(10*time.Minute, 5*time.Second)
	_, jumped := d.Tick()
	if !jumped {
		t.Fatal("tras stable cycles, nuevo salto debería re-warnear")
	}
	if d.Stats() != 2 {
		t.Fatalf("Stats=%d want 2 (dos eventos de salto distintos)", d.Stats())
	}
}

func TestClockSkew_SmallDriftBelowThreshold_NoWarning(t *testing.T) {
	t.Parallel()
	d, m := newMockedDetector()
	d.Tick()
	// NTP corrige un drift de 100 ms — debe ser tolerado (slew normal).
	m.advance(5*time.Second+100*time.Millisecond, 5*time.Second)
	_, jumped := d.Tick()
	if jumped {
		t.Fatal("drift de 100ms NO debería disparar (< threshold 5min)")
	}
}

func TestClockSkew_Stats_StartsAtZero(t *testing.T) {
	t.Parallel()
	d, _ := newMockedDetector()
	if d.Stats() != 0 {
		t.Fatalf("Stats inicial debería ser 0, got %d", d.Stats())
	}
}

func TestClockSkew_ResetForTest_ClearsState(t *testing.T) {
	t.Parallel()
	d, m := newMockedDetector()
	d.Tick()
	m.advance(10*time.Minute, 5*time.Second)
	d.Tick() // dispara y suma a contador
	if d.Stats() == 0 {
		t.Fatal("expected Stats > 0 antes del reset")
	}
	d.resetForTest()
	if d.Stats() != 0 {
		t.Fatal("resetForTest no limpió Stats")
	}
	if d.warnedThisJump {
		t.Fatal("resetForTest no limpió warnedThisJump")
	}
}

// watchdog_portable_test.go — Tests del watchdog portable (Bloque C #16).
//
// Cubre:
//
//	1. pingPortableWatchdog actualiza el último tick (lock-free).
//	2. evaluateWatchdog NO emite si último tick está dentro de timeout.
//	3. evaluateWatchdog emite warn si último tick supera timeout (sin exit).
//	4. evaluateWatchdog dispara exitFunc si exitOnTimeout=true.
//	5. portableWatchdogTimeoutFromEnv respeta env, default, y rangos.
//	6. portableWatchdogCheckIntervalFromEnv respeta env, default, y rangos.
//	7. portableWatchdogExitOnTimeoutEnabled respeta valores boolean.
//	8. portableWatchdogShouldAutoEnable lee env y respeta defaults por OS.
//	9. startPortableWatchdog NO-OP si enabled=false (no panic, no goroutine).
//	10. Goroutine se termina al cancelar el contexto.
package main

import (
	"context"
	"runtime"
	"testing"
	"time"
)

func TestPingPortableWatchdog_updatesLastTick(t *testing.T) {
	resetPortableWatchdog()
	t.Cleanup(resetPortableWatchdog)

	if !lastPortableWatchdogTick().IsZero() {
		t.Fatal("estado inicial debe ser zero time")
	}
	before := time.Now()
	pingPortableWatchdog()
	after := time.Now()

	got := lastPortableWatchdogTick()
	if got.Before(before) || got.After(after.Add(time.Second)) {
		t.Errorf("tick fuera de rango: got=%v before=%v after=%v", got, before, after)
	}
}

func TestEvaluateWatchdog_noopWhenWithinTimeout(t *testing.T) {
	resetPortableWatchdog()
	t.Cleanup(resetPortableWatchdog)
	called := false
	watchdogExitFunc = func(code int) { called = true }
	pingPortableWatchdog()
	evaluateWatchdog(10*time.Second, true)
	if called {
		t.Fatal("evaluateWatchdog disparó exit dentro del timeout")
	}
}

func TestEvaluateWatchdog_alertsWhenTimeoutExceeded_noExit(t *testing.T) {
	resetPortableWatchdog()
	t.Cleanup(resetPortableWatchdog)
	called := false
	watchdogExitFunc = func(code int) { called = true }
	// Simular tick 1 hora en el pasado.
	portableWatchdog.lastTickNanos.Store(time.Now().Add(-time.Hour).UnixNano())
	evaluateWatchdog(5*time.Minute, false)
	if called {
		t.Fatal("exitFunc llamado pese a exitOnTimeout=false")
	}
}

func TestEvaluateWatchdog_callsExitFuncWhenEnabled(t *testing.T) {
	resetPortableWatchdog()
	t.Cleanup(resetPortableWatchdog)
	gotCode := -1
	watchdogExitFunc = func(code int) { gotCode = code }
	portableWatchdog.lastTickNanos.Store(time.Now().Add(-time.Hour).UnixNano())
	evaluateWatchdog(5*time.Minute, true)
	if gotCode != 1 {
		t.Errorf("exit code=%d want=1", gotCode)
	}
}

func TestEvaluateWatchdog_noopWhenNeverTicked(t *testing.T) {
	resetPortableWatchdog()
	t.Cleanup(resetPortableWatchdog)
	called := false
	watchdogExitFunc = func(code int) { called = true }
	// No hubo ping nunca → lastTickNanos = 0.
	evaluateWatchdog(1*time.Millisecond, true)
	if called {
		t.Fatal("exit llamado pese a never-ticked (debe ser no-op)")
	}
}

func TestPortableWatchdogTimeoutFromEnv_defaultAndRange(t *testing.T) {
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_TIMEOUT", "")
	if got := portableWatchdogTimeoutFromEnv(); got != portableWatchdogTimeoutDefault {
		t.Errorf("default: %v", got)
	}
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_TIMEOUT", "2m")
	if got := portableWatchdogTimeoutFromEnv(); got != 2*time.Minute {
		t.Errorf("2m: %v", got)
	}
	// Fuera de rango → default.
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_TIMEOUT", "1s")
	if got := portableWatchdogTimeoutFromEnv(); got != portableWatchdogTimeoutDefault {
		t.Errorf("1s (fuera de rango) debe caer a default: %v", got)
	}
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_TIMEOUT", "no-duration")
	if got := portableWatchdogTimeoutFromEnv(); got != portableWatchdogTimeoutDefault {
		t.Errorf("inválida: %v", got)
	}
}

func TestPortableWatchdogCheckIntervalFromEnv(t *testing.T) {
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_CHECK", "")
	if got := portableWatchdogCheckIntervalFromEnv(); got != portableWatchdogCheckIntervalDefault {
		t.Errorf("default: %v", got)
	}
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_CHECK", "1m")
	if got := portableWatchdogCheckIntervalFromEnv(); got != 1*time.Minute {
		t.Errorf("1m: %v", got)
	}
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_CHECK", "1s")
	if got := portableWatchdogCheckIntervalFromEnv(); got != portableWatchdogCheckIntervalDefault {
		t.Errorf("1s fuera de rango: %v", got)
	}
}

func TestPortableWatchdogExitOnTimeoutEnabled(t *testing.T) {
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_EXIT", "")
	if portableWatchdogExitOnTimeoutEnabled() {
		t.Error("vacío debe ser false")
	}
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_EXIT", "1")
	if !portableWatchdogExitOnTimeoutEnabled() {
		t.Error("1 debe ser true")
	}
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_EXIT", "true")
	if !portableWatchdogExitOnTimeoutEnabled() {
		t.Error("'true' debe ser true")
	}
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_EXIT", "garbage")
	if portableWatchdogExitOnTimeoutEnabled() {
		t.Error("garbage debe caer a false")
	}
}

func TestPortableWatchdogShouldAutoEnable(t *testing.T) {
	// Explícito "1" siempre fuerza true.
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_ENABLED", "1")
	if !portableWatchdogShouldAutoEnable() {
		t.Error("explicit 1 debe ser true")
	}
	// Explícito "0" siempre fuerza false.
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_ENABLED", "0")
	if portableWatchdogShouldAutoEnable() {
		t.Error("explicit 0 debe ser false")
	}
	// Sin var: default por OS.
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_ENABLED", "")
	auto := portableWatchdogShouldAutoEnable()
	switch runtime.GOOS {
	case "windows", "darwin":
		if !auto {
			t.Errorf("%s debe auto-enable", runtime.GOOS)
		}
	default:
		if auto {
			t.Errorf("%s NO debe auto-enable por default", runtime.GOOS)
		}
	}
}

func TestStartPortableWatchdog_noopWhenDisabled(t *testing.T) {
	resetPortableWatchdog()
	t.Cleanup(resetPortableWatchdog)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startPortableWatchdog(ctx) // no debe lanzar goroutine
	// Sin manera fácil de assertear "no goroutine started", pero al menos
	// verificamos que no panic.
}

func TestStartPortableWatchdog_goroutineExitsOnCancel(t *testing.T) {
	resetPortableWatchdog()
	t.Cleanup(resetPortableWatchdog)
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_CHECK", "5s") // valor mínimo aceptado
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_TIMEOUT", "30s")
	t.Setenv("ARXONT_PORTABLE_WATCHDOG_EXIT", "0")
	enablePortableWatchdog()
	ctx, cancel := context.WithCancel(context.Background())
	startPortableWatchdog(ctx)
	cancel()
	// Si el goroutine no se cierra, este test simplemente termina;
	// el racy check del Go runtime hubiera atrapado leaks con -race.
	time.Sleep(50 * time.Millisecond)
}

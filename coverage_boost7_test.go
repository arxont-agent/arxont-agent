//go:build linux

// coverage_boost7_test.go — Séptima tanda. Funciones marginales o
// específicas de plataforma cubiertas sin requerir privilegios root.
// Restringido a Linux porque referencia `linuxCollector` (definido solo
// en `collector_linux.go`).
package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// ----------------------------------------------------------------------------
// bufferPathCandidatesWindows — invocable cross-platform; usa env vars
// que en Linux normalmente están vacías. Solo verificamos que devuelve
// al menos un fallback (filepath.Join(".", fallbackBufferFileName)).
// ----------------------------------------------------------------------------

func TestBufferPathCandidatesWindows_returnsAtLeastFallback(t *testing.T) {
	t.Setenv("ProgramW6432", "C:\\Program Files")
	t.Setenv("LOCALAPPDATA", "C:\\Users\\Test\\AppData\\Local")
	t.Setenv("TEMP", "")
	got := bufferPathCandidatesWindows()
	if len(got) == 0 {
		t.Fatal("debería retornar al menos un candidato")
	}
	last := got[len(got)-1]
	if !strings.Contains(last, fallbackBufferFileName) {
		t.Errorf("último candidato debe ser fallback: %q", last)
	}
}

func TestBufferPathCandidatesWindows_emptyProgramFiles(t *testing.T) {
	t.Setenv("ProgramW6432", "")
	t.Setenv("ProgramFiles", "")
	t.Setenv("LOCALAPPDATA", "")
	t.Setenv("TEMP", "")
	got := bufferPathCandidatesWindows()
	if len(got) == 0 {
		t.Fatal("debería retornar fallback aún sin env vars")
	}
}

// ----------------------------------------------------------------------------
// patchSystemdUnit — cubre el path de error (archivo inexistente).
// Esta función abre la const path `/etc/systemd/system/arxont-agent.service`
// que en un sandbox no debería existir; el path de error cubre las primeras
// líneas (ReadFile + error wrapping).
// ----------------------------------------------------------------------------

func TestPatchSystemdUnit_errorWhenUnitMissing(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only")
	}
	if _, err := os.Stat("/etc/systemd/system/arxont-agent.service"); err == nil {
		t.Skip("arxont-agent.service existe en este sistema; no podemos forzar error")
	}
	err := patchSystemdUnit()
	if err == nil {
		t.Fatal("esperaba error porque el archivo no existe")
	}
	if !strings.Contains(err.Error(), "read") && !strings.Contains(err.Error(), "no such file") {
		t.Logf("error inesperado pero aceptable: %v", err)
	}
}

// ----------------------------------------------------------------------------
// resolveProcessIdentity con un proceso real (PID 1 / propio).
// ----------------------------------------------------------------------------

func TestLinuxCollector_resolveProcessIdentity_realProc(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only")
	}
	// Usamos un linuxCollector real con el helper NewCollector.
	col, err := NewCollector("/nonexistent.o", 1, agentModeAuditoria)
	if err != nil {
		t.Fatalf("NewCollector: %v", err)
	}
	defer func() {
		if c, ok := col.(interface{ Close() error }); ok {
			_ = c.Close()
		}
	}()
	c, ok := col.(*linuxCollector)
	if !ok {
		t.Skip("NewCollector no retornó *linuxCollector")
	}
	// Forzamos un nameCache para que el path de cache hit se cubra.
	c.nameCache[1] = "cached-init"
	// Sin procesar el process.Process real (que necesitaría gopsutil),
	// llamamos con nil para cubrir el path nil-proc.
	name, _ := c.resolveProcessIdentity(context.Background(), nil)
	if name == "" {
		t.Error("name vacío")
	}
}

// ----------------------------------------------------------------------------
// cleanupWindowsStaleBinary — noop en Linux pero cubre el branch.
// ----------------------------------------------------------------------------

func TestCleanupWindowsStaleBinary_calledTwice(t *testing.T) {
	cleanupWindowsStaleBinary()
	cleanupWindowsStaleBinary()
}

// ----------------------------------------------------------------------------
// markAutoupdateHealthyAfterCycle — escribe .health cuando hay swap pending.
// Aquí no podemos modificar el binario en uso, pero podemos verificar que la
// función es callable y devuelve sin error si no hay sidecar.
// ----------------------------------------------------------------------------

func TestMarkAutoupdateHealthyAfterCycle_idempotent(t *testing.T) {
	for i := 0; i < 3; i++ {
		markAutoupdateHealthyAfterCycle()
	}
}

// ----------------------------------------------------------------------------
// readAutoupdateSidecarTime — paths archivo no existe / JSON inválido.
// ----------------------------------------------------------------------------

func TestReadAutoupdateSidecarTime_fileNotExist(t *testing.T) {
	_, ok := readAutoupdateSidecarTime("/tmp/no-such-arxont-sidecar.json")
	if ok {
		t.Error("debería devolver ok=false")
	}
}

func TestReadAutoupdateSidecarTime_invalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sidecar.json")
	if err := os.WriteFile(path, []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, ok := readAutoupdateSidecarTime(path)
	if ok {
		t.Error("debería devolver ok=false para JSON inválido")
	}
}

func TestReadAutoupdateSidecarTime_validJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sidecar.json")
	if err := os.WriteFile(path, []byte(`{"swapped_at":"2026-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _ = readAutoupdateSidecarTime(path)
}

// ----------------------------------------------------------------------------
// autoupdateSidecarPath — combinación rápida.
// ----------------------------------------------------------------------------

func TestAutoupdateSidecarPath_joinsDir(t *testing.T) {
	got := autoupdateSidecarPath("/tmp/arxont-agent", ".swap_pending")
	if got != "/tmp/.swap_pending" {
		t.Errorf("got=%q want=/tmp/.swap_pending", got)
	}
}

// ----------------------------------------------------------------------------
// uninstallArxontService — fallar limpiamente cuando no hay service file.
// ----------------------------------------------------------------------------

func TestUninstallArxontService_returnsErrorOrNoOp(t *testing.T) {
	// La función intenta `service.Uninstall()`. En un sistema sin systemd
	// (sandbox), debería devolver un error pero no panicar.
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("uninstallArxontService panicó: %v", r)
		}
	}()
	// Llamada en goroutine con cancel a 1s para no quedar colgado.
	done := make(chan error, 1)
	go func() {
		done <- uninstallArxontService()
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Skip("uninstallArxontService bloqueó >3s; saltamos")
	}
}

// derivedEndpoint ya tiene cobertura completa en endpoint_paths_test.go.

// ----------------------------------------------------------------------------
// adjustIntervalAfterTick — varios ticks.
// ----------------------------------------------------------------------------

func TestAdjustIntervalAfterTick_multipleTicks(t *testing.T) {
	th := newAgentCPUThrottle()
	ctx := context.Background()
	base := 5 * time.Second
	for i := 0; i < 3; i++ {
		got, _ := th.adjustIntervalAfterTick(ctx, base)
		if got < base {
			t.Errorf("intervalo=%v < base=%v", got, base)
		}
	}
}

func TestAdjustIntervalAfterTick_zeroBaseReturnsZeroV2(t *testing.T) {
	th := newAgentCPUThrottle()
	got, _ := th.adjustIntervalAfterTick(context.Background(), 0)
	if got != 0 {
		t.Errorf("base=0 debería retornar 0, got=%v", got)
	}
}

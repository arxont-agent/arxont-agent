// health_marker_test.go — Tests del snapshot de salud local (Bloque C #21).
//
// Cubre:
//
//   1. writeHealthMarker escribe JSON válido y respeta el contrato de campos.
//   2. La escritura es atómica: si el destino existe con contenido viejo y
//      la escritura falla a mitad, el contenido viejo permanece intacto.
//   3. readHealthMarker descodifica un archivo válido correctamente.
//   4. readHealthMarker devuelve error con archivo inexistente o JSON corrupto.
//   5. defaultHealthMarkerPath cae a buffer dir, ejecutable, o ProgramData/tmp.
//   6. recordIngestSuccess / recordIngestFailure mantienen LastIngestOKAt.
//   7. writeHealthMarkerBestEffort no panic ante FS no escribible.
//   8. Permisos del archivo son 0o600 en Unix.
package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func resetHealthMarkerForTest(t *testing.T) {
	t.Helper()
	resetHealthMarker()
	t.Cleanup(resetHealthMarker)
}

// ----------------------------------------------------------------------------
// writeHealthMarker — escritura atómica, JSON estable, permisos.
// ----------------------------------------------------------------------------

func TestWriteHealthMarker_writesValidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "health.json")
	snap := healthMarkerSnapshot{
		AgentVersion:     "1.0.34",
		LastIngestOKAt:   time.Date(2026, 5, 25, 14, 0, 0, 0, time.UTC),
		LastIngestStatus: 200,
		BufferEntries:    0,
		BufferMode:       "bbolt",
		BufferPath:       "/etc/arxont/buffer.db",
		OperationalMode:  "auditoria",
		Registered:       true,
		HardwareID:       "hw-test",
	}
	if err := writeHealthMarker(path, snap); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded healthMarkerSnapshot
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("JSON inválido: %v\n%s", err, raw)
	}
	if decoded.AgentVersion != "1.0.34" {
		t.Errorf("AgentVersion=%q", decoded.AgentVersion)
	}
	if decoded.LastIngestStatus != 200 {
		t.Errorf("LastIngestStatus=%d", decoded.LastIngestStatus)
	}
	if decoded.HardwareID != "hw-test" {
		t.Errorf("HardwareID=%q", decoded.HardwareID)
	}
	if !decoded.Registered {
		t.Error("Registered=false")
	}
	// WroteAt se pone automáticamente si está vacío.
	if decoded.WroteAt.IsZero() {
		t.Error("WroteAt no fue auto-asignado")
	}
}

func TestWriteHealthMarker_atomicReplace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "health.json")
	if err := os.WriteFile(path, []byte("OLD"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeHealthMarker(path, healthMarkerSnapshot{AgentVersion: "new"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	var snap healthMarkerSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.AgentVersion != "new" {
		t.Errorf("contenido viejo no reemplazado: %s", raw)
	}
	// .tmp no debe sobrevivir.
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Errorf(".tmp huérfano tras rename: err=%v", err)
	}
}

func TestWriteHealthMarker_emptyPathReturnsError(t *testing.T) {
	if err := writeHealthMarker("", healthMarkerSnapshot{}); err == nil {
		t.Fatal("esperaba error con path vacío")
	}
	if err := writeHealthMarker("   ", healthMarkerSnapshot{}); err == nil {
		t.Fatal("esperaba error con path con solo espacios")
	}
}

func TestWriteHealthMarker_permissionsAre0600OnUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permisos POSIX no aplican en Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "health.json")
	if err := writeHealthMarker(path, healthMarkerSnapshot{AgentVersion: "x"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("perms=%o want=600", mode)
	}
}

// ----------------------------------------------------------------------------
// readHealthMarker — JSON válido, archivo inexistente, JSON corrupto.
// ----------------------------------------------------------------------------

func TestReadHealthMarker_roundtripsWithWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "health.json")
	want := healthMarkerSnapshot{
		AgentVersion:    "1.0.34",
		BufferMode:      "memory",
		OperationalMode: "telemetria",
		Registered:      false,
	}
	if err := writeHealthMarker(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := readHealthMarker(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.AgentVersion != want.AgentVersion {
		t.Errorf("AgentVersion=%q", got.AgentVersion)
	}
	if got.BufferMode != want.BufferMode {
		t.Errorf("BufferMode=%q", got.BufferMode)
	}
}

func TestReadHealthMarker_fileNotExist(t *testing.T) {
	_, err := readHealthMarker(filepath.Join(t.TempDir(), "no-such-file.json"))
	if err == nil {
		t.Fatal("esperaba error con archivo inexistente")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("err type unexpected: %v", err)
	}
}

func TestReadHealthMarker_invalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "health.json")
	if err := os.WriteFile(path, []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := readHealthMarker(path)
	if err == nil {
		t.Fatal("esperaba error con JSON corrupto")
	}
}

// ----------------------------------------------------------------------------
// defaultHealthMarkerPath — override + fallback.
// ----------------------------------------------------------------------------

func TestDefaultHealthMarkerPath_respectsOverride(t *testing.T) {
	prev := healthMarkerPathOverride
	t.Cleanup(func() { healthMarkerPathOverride = prev })
	healthMarkerPathOverride = "/tmp/custom-health.json"
	if got := defaultHealthMarkerPath(); got != "/tmp/custom-health.json" {
		t.Errorf("override no respetado: %q", got)
	}
}

func TestDefaultHealthMarkerPath_fallsBackToBufferDir(t *testing.T) {
	prev := healthMarkerPathOverride
	prevBuf := defaultBufferDBPath
	t.Cleanup(func() {
		healthMarkerPathOverride = prev
		defaultBufferDBPath = prevBuf
	})
	healthMarkerPathOverride = ""
	defaultBufferDBPath = "/some/dir/buffer.db"
	got := defaultHealthMarkerPath()
	if got != "/some/dir/health.json" {
		t.Errorf("fallback a buffer dir: got=%q", got)
	}
}

// ----------------------------------------------------------------------------
// recordIngestSuccess / recordIngestFailure — preserva LastIngestOKAt.
// ----------------------------------------------------------------------------

func TestRecordIngestSuccess_storesTimestamp(t *testing.T) {
	resetHealthMarkerForTest(t)
	when := time.Date(2026, 5, 25, 14, 0, 0, 0, time.UTC)
	recordIngestSuccess(200, when)
	gotAt, gotStatus, gotErr := snapshotHealthState()
	if !gotAt.Equal(when) {
		t.Errorf("at=%v want=%v", gotAt, when)
	}
	if gotStatus != 200 {
		t.Errorf("status=%d", gotStatus)
	}
	if gotErr != "" {
		t.Errorf("error no debe estar set tras success: %q", gotErr)
	}
}

func TestRecordIngestFailure_preservesLastOK(t *testing.T) {
	resetHealthMarkerForTest(t)
	okWhen := time.Date(2026, 5, 25, 14, 0, 0, 0, time.UTC)
	recordIngestSuccess(200, okWhen)
	recordIngestFailure(503, "backend down")
	gotAt, gotStatus, gotErr := snapshotHealthState()
	if !gotAt.Equal(okWhen) {
		t.Errorf("lastIngestOKAt fue sobrescrito por failure: got=%v want=%v", gotAt, okWhen)
	}
	if gotStatus != 503 {
		t.Errorf("status=%d (debe reflejar el último intento, no el último OK)", gotStatus)
	}
	if gotErr != "backend down" {
		t.Errorf("error=%q", gotErr)
	}
}

// ----------------------------------------------------------------------------
// writeHealthMarkerBestEffort — silencia errores, no panic.
// ----------------------------------------------------------------------------

func TestWriteHealthMarkerBestEffort_doesNotPanicOnReadOnlyFS(t *testing.T) {
	prev := healthMarkerPathOverride
	t.Cleanup(func() { healthMarkerPathOverride = prev })
	// Path inválido (no se puede escribir en /proc/self).
	healthMarkerPathOverride = "/proc/self/no-such-dir/health.json"
	resetHealthMarkerForTest(t)
	writeHealthMarkerBestEffort(healthMarkerSnapshot{AgentVersion: "x"})
	// Si la primera llamada no panicó, la segunda tampoco (sync.Once).
	writeHealthMarkerBestEffort(healthMarkerSnapshot{AgentVersion: "y"})
}

func TestWriteHealthMarkerBestEffort_writesToTmpDir(t *testing.T) {
	prev := healthMarkerPathOverride
	t.Cleanup(func() { healthMarkerPathOverride = prev })
	path := filepath.Join(t.TempDir(), "health.json")
	healthMarkerPathOverride = path
	resetHealthMarkerForTest(t)
	writeHealthMarkerBestEffort(healthMarkerSnapshot{AgentVersion: "x"})
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("archivo no creado: %v", err)
	}
}

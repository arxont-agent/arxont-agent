// health_marker.go
//
// Snapshot de salud local del agente, persistido a disco como JSON
// tras cada ciclo. Bloque C #21.
//
// Propósito
//
//	Cuando un cliente B2B reporta "el host no está enviando datos a
//	ARXONT", el operador hoy depende de `journalctl -u arxont-agent`
//	(Linux) o del Event Viewer (Windows) para diagnosticar. Ambos
//	requieren acceso al host y conocimiento del SO. Un archivo
//	`/var/run/arxont-agent/health.json` (o equivalente por SO) en JSON
//	estable permite que:
//
//	  1. El equipo de soporte ARXONT pida copiar el archivo al ticket.
//	  2. Un script de monitoreo del cliente lo lea y alerte si
//	     `last_ingest_ok_at` lleva > X minutos rezagado.
//	  3. El comando `--diag` lo incluya en su reporte sin tener que
//	     replicar el cálculo del estado.
//
// Contrato del archivo
//
//	{
//	  "agent_version":        "1.0.34",
//	  "wrote_at":             "2026-05-25T14:00:00Z",
//	  "last_ingest_ok_at":    "2026-05-25T13:59:55Z",
//	  "last_ingest_status":   200,
//	  "last_ingest_error":    "",
//	  "last_cycle_at":        "2026-05-25T14:00:00Z",
//	  "buffer_entries":       0,
//	  "buffer_mode":          "bbolt",
//	  "buffer_path":          "/etc/arxont/buffer.db",
//	  "operational_mode":     "auditoria",
//	  "registered":           true,
//	  "hardware_id":          "abc123…"
//	}
//
//	Campos opcionales se omiten si vacíos (omitempty). La estructura
//	es estable (no se rompe entre versiones).
//
// Garantías de escritura
//
//   - Atómica: se escribe a `<path>.tmp` y luego `os.Rename` → `<path>`.
//     `os.Rename` es atómico en mismo FS para POSIX y Windows (NTFS).
//   - Permisos 0o600: contiene `hardware_id` que se considera dato
//     interno del cliente; no debe ser legible por usuarios no root.
//   - Best-effort: si la escritura falla (FS read-only, permisos),
//     se loguea un warning UNA VEZ pero el ciclo NO aborta.
//   - Resiliente a interrupción: si el agente cae entre `Write` y
//     `Rename`, el archivo viejo permanece intacto (es válido).
//
// Quién lo llama
//
//	`runCollectionCycle` invoca `writeHealthMarker` al final de cada
//	ciclo (éxito o fallo), pasando un `healthMarkerSnapshot` derivado
//	del resultado. NO se llama desde el path crítico de ingesta para
//	no añadir latencia.
package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// healthMarkerSnapshot es el contenido serializable del marker.
// Mantener el orden estable para diffs en code review y consistencia
// entre versiones.
type healthMarkerSnapshot struct {
	AgentVersion      string    `json:"agent_version"`
	WroteAt           time.Time `json:"wrote_at"`
	LastIngestOKAt    time.Time `json:"last_ingest_ok_at,omitempty"`
	LastIngestStatus  int       `json:"last_ingest_status,omitempty"`
	LastIngestError   string    `json:"last_ingest_error,omitempty"`
	LastCycleAt       time.Time `json:"last_cycle_at,omitempty"`
	BufferEntries     int       `json:"buffer_entries"`
	BufferMode        string    `json:"buffer_mode,omitempty"`
	BufferPath        string    `json:"buffer_path,omitempty"`
	OperationalMode   string    `json:"operational_mode,omitempty"`
	Registered        bool      `json:"registered"`
	HardwareID        string    `json:"hardware_id,omitempty"`
}

// healthMarkerWarnOnce evita inundar el log si la escritura falla
// repetidamente (FS sin permiso). Se resetea con `resetHealthMarkerWarn`.
var healthMarkerWarnOnce sync.Once

// healthMarkerPathOverride permite a los tests apuntar a un tmpdir.
// Vacío = usar `defaultHealthMarkerPath()` por plataforma.
var healthMarkerPathOverride string

// healthMarkerState mantiene los campos que persisten entre ciclos
// (último éxito de ingesta). Protegido por mutex; lectura barata.
type healthMarkerState struct {
	mu               sync.Mutex
	lastIngestOKAt   time.Time
	lastIngestStatus int
	lastIngestError  string
}

// healthState es el singleton consultado y actualizado por
// runCollectionCycle. Reseteado por tests con `resetHealthMarker()`.
var healthState healthMarkerState

// recordIngestSuccess actualiza el estado tras una ingesta aceptada.
func recordIngestSuccess(httpStatus int, when time.Time) {
	healthState.mu.Lock()
	healthState.lastIngestOKAt = when
	healthState.lastIngestStatus = httpStatus
	healthState.lastIngestError = ""
	healthState.mu.Unlock()
}

// recordIngestFailure actualiza el estado tras una ingesta fallida.
// Mantiene `lastIngestOKAt` del último éxito previo (no se borra).
func recordIngestFailure(httpStatus int, errMsg string) {
	healthState.mu.Lock()
	healthState.lastIngestStatus = httpStatus
	healthState.lastIngestError = errMsg
	healthState.mu.Unlock()
}

// snapshotHealthState devuelve una copia del estado actual.
func snapshotHealthState() (okAt time.Time, status int, errMsg string) {
	healthState.mu.Lock()
	defer healthState.mu.Unlock()
	return healthState.lastIngestOKAt, healthState.lastIngestStatus, healthState.lastIngestError
}

// resetHealthMarker limpia estado global para aislamiento entre tests.
func resetHealthMarker() {
	healthState.mu.Lock()
	healthState.lastIngestOKAt = time.Time{}
	healthState.lastIngestStatus = 0
	healthState.lastIngestError = ""
	healthState.mu.Unlock()
	resetHealthMarkerWarn()
}

// defaultHealthMarkerPath devuelve la ruta canónica por plataforma.
// Linux/macOS: `<dir-buffer>/health.json` (mismo dir que el buffer
// bbolt, ya validado como escribible al arranque).
// Windows: junto al ejecutable o en %ProgramData%\Arxont.
//
// Si no se puede determinar una ruta escribible, devuelve "".
func defaultHealthMarkerPath() string {
	if p := strings.TrimSpace(healthMarkerPathOverride); p != "" {
		return p
	}
	if p := strings.TrimSpace(defaultBufferDBPath); p != "" {
		return filepath.Join(filepath.Dir(p), "health.json")
	}
	// Fallback: junto al ejecutable.
	if exe, err := os.Executable(); err == nil {
		return filepath.Join(filepath.Dir(exe), "arxont-health.json")
	}
	if runtime.GOOS == "windows" {
		td := strings.TrimSpace(os.Getenv("ProgramData"))
		if td == "" {
			td = os.TempDir()
		}
		return filepath.Join(td, "Arxont", "health.json")
	}
	return "/tmp/arxont-health.json"
}

// writeHealthMarker serializa `snap` a JSON y lo escribe atómicamente
// en la ruta resuelta. Errores se loguean UNA VEZ y se descartan: la
// pérdida del marker no debe romper el ciclo de ingesta.
//
// Si `path` está vacío (no se pudo resolver al arranque), es no-op.
func writeHealthMarker(path string, snap healthMarkerSnapshot) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("health marker path empty")
	}
	if snap.WroteAt.IsZero() {
		snap.WroteAt = time.Now().UTC()
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		// Best-effort: el dir suele existir (mismo dir que el buffer).
		_ = os.MkdirAll(dir, 0o750)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp) // limpiar para no dejar tmp huérfano
		return err
	}
	return nil
}

// writeHealthMarkerBestEffort llama a writeHealthMarker y loguea el
// primer error que ocurra. Diseñado para ser llamado desde el path de
// ingesta sin propagar errores. NO es no-op silente: el primer fallo
// se loguea con todos los detalles para diagnóstico.
func writeHealthMarkerBestEffort(snap healthMarkerSnapshot) {
	path := defaultHealthMarkerPath()
	if path == "" {
		return
	}
	if err := writeHealthMarker(path, snap); err != nil {
		healthMarkerWarnOnce.Do(func() {
			logWarn("health_marker", "no se pudo persistir snapshot de salud local; reintentos silenciados", map[string]any{
				"error": err.Error(),
				"path":  path,
			})
		})
	}
}

// readHealthMarker lee el JSON y devuelve el snapshot. Si el archivo
// no existe o está corrupto, devuelve (zero, err). Diseñado para
// consumirse desde `--diag` o herramientas de soporte.
func readHealthMarker(path string) (healthMarkerSnapshot, error) {
	var snap healthMarkerSnapshot
	raw, err := os.ReadFile(path)
	if err != nil {
		return snap, err
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		return snap, err
	}
	return snap, nil
}

// resetHealthMarkerWarn vuelve a habilitar el warn de fallo (usado en tests).
func resetHealthMarkerWarn() {
	healthMarkerWarnOnce = sync.Once{}
}

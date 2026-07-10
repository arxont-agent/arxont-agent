// ephemeral_buffer.go — Capa 2: buffer en memoria de procesos efímeros entre ciclos de muestreo.
package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	ephemeralBufferMaxLen   = 100
	ephemeralPIDPathPrefix  = "ephemeral:pid:"
)

// ephemeralExecutablePath devuelve la ruta del ejecutable para inventario.
// Si el poller no pudo resolver exe ([unknown]), usa un identificador estable por PID
// para que el backend reciba un executable_path no vacío (forense Capa 2).
func ephemeralExecutablePath(e EphemeralProcess) string {
	path := strings.TrimSpace(e.Path)
	if path != "" && path != "[unknown]" {
		return path
	}
	return fmt.Sprintf("%s%d", ephemeralPIDPathPrefix, e.PID)
}

// EphemeralProcess registra una aparición breve de un PID no visto en el micro-ciclo anterior.
type EphemeralProcess struct {
	Name      string    `json:"name"`
	PID       int32     `json:"pid"`
	Path      string    `json:"path"`
	StartedAt time.Time `json:"started_at"`
}

var (
	ephemeralBuffer []EphemeralProcess
	ephemeralMu     sync.Mutex
)

// RecordEphemeralProcess añade una entrada si hay capacidad (FIFO por recorte del más antiguo).
func RecordEphemeralProcess(pid int32, name, path string, startedAt time.Time) {
	name = strings.TrimSpace(name)
	path = strings.TrimSpace(path)
	if name == "" {
		name = "[unknown]"
	}
	if path == "" {
		path = "[unknown]"
	}
	ephemeralMu.Lock()
	defer ephemeralMu.Unlock()
	ephemeralBuffer = append(ephemeralBuffer, EphemeralProcess{
		Name:      name,
		PID:       pid,
		Path:      path,
		StartedAt: startedAt.UTC(),
	})
	if len(ephemeralBuffer) > ephemeralBufferMaxLen {
		ephemeralBuffer = ephemeralBuffer[len(ephemeralBuffer)-ephemeralBufferMaxLen:]
	}
}

// TakeEphemeralProcessesForInventory devuelve una copia del buffer y lo vacía para el siguiente período.
func TakeEphemeralProcessesForInventory() []EphemeralProcess {
	ephemeralMu.Lock()
	defer ephemeralMu.Unlock()
	if len(ephemeralBuffer) == 0 {
		return nil
	}
	out := make([]EphemeralProcess, len(ephemeralBuffer))
	copy(out, ephemeralBuffer)
	ephemeralBuffer = ephemeralBuffer[:0]
	return out
}

// isUnresolvedPIDPlaceholderName identifica nombres sintéticos pid-<dígitos>
// cuando el poller no pudo resolver el comm del proceso.
func isUnresolvedPIDPlaceholderName(name string) bool {
	name = strings.TrimSpace(name)
	if !strings.HasPrefix(name, "pid-") {
		return false
	}
	suffix := name[len("pid-"):]
	if suffix == "" {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return false
		}
	}
	return true
}

// ephemeralToInventoryItem convierte un efímero en ítem de inventario con hash calculado.
func ephemeralToInventoryItem(e EphemeralProcess) ProcessInventoryItem {
	// Aplicar clasificación por nombre ANTES de construir path ficticio.
	// Las reglas de kernel (kworker/, ksoftirqd/, [nombre]) no dependen del path.
	// Esto evita que hilos del kernel con exe no resuelto lleguen como user_process.
	nameForClassify := strings.TrimSpace(e.Name)
	if nameForClassify == "" || nameForClassify == "[unknown]" {
		if e.PID > 0 {
			nameForClassify = fmt.Sprintf("pid-%d", e.PID)
		}
	}

	// Clasificación temprana solo por nombre (reglas 2-3) — sin usar exe vacío (regla 1)
	if isKernelThreadByName(nameForClassify) {
		return ProcessInventoryItem{}
	}

	// A partir de aquí construir path y clasificar con path real si existe
	path := ephemeralExecutablePath(e)
	rawPath := strings.TrimSpace(e.Path)
	name := nameForClassify
	if name == "[unknown]" || strings.HasPrefix(name, "pid-") {
		if rawPath != "" && rawPath != "[unknown]" {
			name = filepath.Base(rawPath)
		}
	}

	classifyPath := rawPath
	if classifyPath == "" || classifyPath == "[unknown]" {
		classifyPath = path
	}
	kind := ClassifyProcess(name, classifyPath, currentOSFamily())
	if kind == ProcessKindKernelThread {
		return ProcessInventoryItem{}
	}

	// Comm no resuelto: descartar placeholders pid-N (no auditables en backend).
	if isUnresolvedPIDPlaceholderName(name) {
		return ProcessInventoryItem{}
	}

	exHash, shaHash := inventoryHashes(path)
	ppid, uid, username := lookupProcessOwnerByPID(context.Background(), e.PID)
	return ProcessInventoryItem{
		Name:           name,
		ExecutablePath: path,
		ExecutableHash: exHash,
		Sha256Hash:     shaHash,
		ProcessKind:    kind,
		PPID:           ppid,
		UID:            uid,
		Username:       username,
	}
}

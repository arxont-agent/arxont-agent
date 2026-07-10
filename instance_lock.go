package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// instanceLockPath devuelve la ruta del lockfile exclusivo del agente.
//
// Resolución (Bloque F #11):
//  1. `testInstanceLockPath` (solo tests).
//  2. Env override `ARXONT_LOCK_DIR/arxont-agent.lock` (operador
//     decide ubicación alternativa para hosts con /var/run no
//     escribible, e.g. contenedores sin tmpfs en /run).
//  3. Default por OS:
//     - Windows: `%TEMP%\arxont-agent.lock`.
//     - Linux/macOS: `/var/run/arxont-agent.lock`.
func instanceLockPath() string {
	if testInstanceLockPath != "" {
		return testInstanceLockPath
	}
	if v := strings.TrimSpace(os.Getenv("ARXONT_LOCK_DIR")); v != "" {
		return filepath.Join(v, "arxont-agent.lock")
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(os.TempDir(), "arxont-agent.lock")
	}
	return "/var/run/arxont-agent.lock"
}

// testInstanceLockPath permite inyectar ruta en tests (solo paquete main).
var testInstanceLockPath string

// acquireInstanceLock intenta adquirir un lock exclusivo del proceso.
// Green IT: evita duplicación de carga y snapshots en el mismo host.
//
// Bloque F #11: ABORTA si la ruta canónica no es escribible en lugar de
// caer silenciosamente a `os.TempDir()`. Antes, ese fallback cerraba
// un edge case teórico de doble instancia: si el agente A corría con
// lockfile en `/var/run/arxont-agent.lock` y un segundo arranque B (por
// systemd restart parcial o invocación manual) encontraba `/var/run`
// no escribible, B iba a `/tmp/arxont-agent.lock` y el lock NO
// colisionaba con el de A → doble instancia silenciosa.
//
// Política nueva: fallar fuerte y exigir al operador que arregle los
// permisos o exporte `ARXONT_LOCK_DIR` explícitamente. Mejor un
// startup error claro que un buffer corrompido por escritura concurrente.
func acquireInstanceLock() (*os.File, error) {
	lockPath := instanceLockPath()
	if runtime.GOOS != "windows" {
		dir := filepath.Dir(lockPath)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			lockfileMisconfigHint(dir)
			return nil, fmt.Errorf("lockfile dir %q no creable (Bloque F #11; ver hint en stderr): %w", dir, err)
		}
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		lockfileMisconfigHint(filepath.Dir(lockPath))
		return nil, fmt.Errorf("no se puede crear lockfile %q (Bloque F #11; ver hint en stderr): %w", lockPath, err)
	}
	if err := lockFileExclusive(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("otra instancia del agente está corriendo (lockfile %s): %w", lockPath, err)
	}
	return f, nil
}

// lockfileMisconfigHint imprime en stderr instrucciones operacionales
// claras cuando el lockfile no puede crearse en la ruta canónica. Antes
// el agente caía silenciosamente a `os.TempDir()`; ahora aborta y
// explica al operador las tres salidas válidas (Bloque F #11).
func lockfileMisconfigHint(dir string) {
	const tpl = "" +
		"arxont: lockfile dir %q no es escribible.\n" +
		"  El agente NO usará un lock en ubicación distinta a la canónica\n" +
		"  porque genera riesgo de doble instancia silenciosa.\n" +
		"  Opciones:\n" +
		"    1. Arreglar permisos de %s para el usuario del agente.\n" +
		"    2. Exportar ARXONT_LOCK_DIR=/ruta/escribible y reintentar.\n" +
		"    3. En contenedores: montar tmpfs en /run o ARXONT_LOCK_DIR=/tmp.\n"
	fmt.Fprintf(os.Stderr, tpl, dir, dir)
}

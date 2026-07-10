// updater_rollback_e2e_test.go — Tests E2E del mecanismo de rollback
// automático del autoupdate.
//
// El contrato es:
//
//  1. Cuando un nuevo binario reemplaza al actual, `writeAutoupdateSwapPending`
//     crea `.swap_pending` con timestamp del swap.
//
//  2. Al cabo del primer ciclo exitoso de ingest, el agente nuevo invoca
//     `markAutoupdateHealthyAfterCycle` que escribe `.health` con timestamp
//     posterior al swap.
//
//  3. En cada arranque, `maybeRollbackFailedAutoupdate` evalúa:
//     - sin `.swap_pending` → nada que hacer (no hubo swap reciente);
//     - `.health > .swap_pending` → binario nuevo es estable, no rollback;
//     - aún dentro de `autoupdateRollbackGracePeriod` (10 min) → esperar;
//     - sin backup `.old` → no se puede revertir, limpiar pending;
//     - en otro caso → renombrar `exe.old` → `exe`, eliminar sidecars.
//
//  4. `maybeFinalizeAutoupdateBackup` elimina `.old` y sidecars cuando el
//     binario nuevo se confirmó saludable (cierre limpio del swap).
//
// Estos tests blindan ese contrato sin necesidad de ejecutar el binario:
// trabajamos solo con archivos en disco y verificamos las acciones.
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// fakeBinaryEnv prepara un entorno temporal que simula un agente instalado:
//
//	tmp/
//	  arxont-agent          (binario "nuevo" tras el swap)
//	  arxont-agent.old      (backup del binario "viejo", solo si keepOld)
//	  arxont-agent.swap_pending  (creado por writeAutoupdateSwapPending)
//
// Devuelve la ruta del binario simulado.
func fakeBinaryEnv(t *testing.T, keepOld bool) string {
	t.Helper()
	dir := t.TempDir()
	exePath := filepath.Join(dir, "arxont-agent")
	if err := os.WriteFile(exePath, []byte("NEW BINARY v2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if keepOld {
		if err := os.WriteFile(exePath+".old", []byte("OLD BINARY v1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return exePath
}

// writeSidecar crea un sidecar (.swap_pending o .health) con timestamp dado.
func writeSidecar(t *testing.T, exePath, name string, ts time.Time) {
	t.Helper()
	field := "swapped_at"
	if name == autoupdateHealthFileName {
		field = "healthy_at"
	}
	payload, err := json.Marshal(map[string]string{field: ts.UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	path := autoupdateSidecarPath(exePath, name)
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readBinary(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

// TestMaybeRollbackFailedAutoupdate_restoresOldBinary cubre el escenario
// crítico: el binario nuevo fue swapeado hace >10 min, nunca completó
// un ciclo exitoso (no hay `.health`), y existe el backup `.old`. El
// rollback debe restaurar el viejo y limpiar `.swap_pending`.
//
// Sin este mecanismo, un autoupdate fallido dejaría al host sin
// telemetría hasta intervención manual del operador.
func TestMaybeRollbackFailedAutoupdate_restoresOldBinary(t *testing.T) {
	exePath := fakeBinaryEnv(t, true)
	// Simulamos un swap hecho hace 30 min (más allá del grace period
	// de 10 min) sin `.health`: el nuevo binario no llegó a ingest exitoso.
	writeSidecar(t, exePath, autoupdateSwapPendingFileName, time.Now().Add(-30*time.Minute))

	maybeRollbackFailedAutoupdate(exePath)

	if got := readBinary(t, exePath); got != "OLD BINARY v1\n" {
		t.Fatalf("exe content=%q want %q — rollback NO restauró el viejo binario", got, "OLD BINARY v1\n")
	}
	if _, err := os.Stat(exePath + ".old"); !os.IsNotExist(err) {
		t.Fatalf(".old debería estar removido tras rollback (rename), stat err=%v", err)
	}
	if _, err := os.Stat(autoupdateSidecarPath(exePath, autoupdateSwapPendingFileName)); !os.IsNotExist(err) {
		t.Fatal(".swap_pending debería estar removido tras rollback")
	}
}

// TestMaybeRollbackFailedAutoupdate_keepsNewWhenHealthy verifica que NO
// hay rollback si `.health` es posterior al swap: el agente nuevo ya
// probó conectividad real con el backend.
func TestMaybeRollbackFailedAutoupdate_keepsNewWhenHealthy(t *testing.T) {
	exePath := fakeBinaryEnv(t, true)
	swapTime := time.Now().Add(-30 * time.Minute)
	healthyTime := swapTime.Add(2 * time.Minute) // healthy ANTES del grace
	writeSidecar(t, exePath, autoupdateSwapPendingFileName, swapTime)
	writeSidecar(t, exePath, autoupdateHealthFileName, healthyTime)

	maybeRollbackFailedAutoupdate(exePath)

	if got := readBinary(t, exePath); got != "NEW BINARY v2\n" {
		t.Fatalf("exe fue revertido aunque está healthy: contenido=%q", got)
	}
	if got := readBinary(t, exePath+".old"); got != "OLD BINARY v1\n" {
		t.Fatalf(".old fue alterado: contenido=%q", got)
	}
}

// TestMaybeRollbackFailedAutoupdate_waitsGracePeriod verifica que durante
// los primeros 10 minutos tras el swap, NO se hace rollback aunque
// no haya `.health` aún — el agente nuevo puede estar arrancando.
func TestMaybeRollbackFailedAutoupdate_waitsGracePeriod(t *testing.T) {
	exePath := fakeBinaryEnv(t, true)
	// swap hace 2 min: aún dentro del grace de 10 min.
	writeSidecar(t, exePath, autoupdateSwapPendingFileName, time.Now().Add(-2*time.Minute))

	maybeRollbackFailedAutoupdate(exePath)

	if got := readBinary(t, exePath); got != "NEW BINARY v2\n" {
		t.Fatalf("rollback prematuro: exe=%q", got)
	}
	if _, err := os.Stat(autoupdateSidecarPath(exePath, autoupdateSwapPendingFileName)); err != nil {
		t.Fatalf(".swap_pending NO debería removerse en grace period: err=%v", err)
	}
}

// TestMaybeRollbackFailedAutoupdate_noOldBackupCleansUp cubre el edge case
// donde `.swap_pending` está expirado pero el backup `.old` desapareció
// (operador limpió manualmente). El rollback no puede restaurar nada,
// pero al menos debe limpiar el sidecar para no entrar en loop infinito
// cada arranque.
func TestMaybeRollbackFailedAutoupdate_noOldBackupCleansUp(t *testing.T) {
	exePath := fakeBinaryEnv(t, false) // sin .old
	writeSidecar(t, exePath, autoupdateSwapPendingFileName, time.Now().Add(-30*time.Minute))

	maybeRollbackFailedAutoupdate(exePath)

	if _, err := os.Stat(autoupdateSidecarPath(exePath, autoupdateSwapPendingFileName)); !os.IsNotExist(err) {
		t.Fatal(".swap_pending debe removerse cuando no hay .old para restaurar (evita loop)")
	}
	if got := readBinary(t, exePath); got != "NEW BINARY v2\n" {
		t.Fatalf("exe fue alterado sin .old: %q", got)
	}
}

// TestMaybeRollbackFailedAutoupdate_noopWithoutSwapPending verifica el
// caso del arranque normal (sin swap pendiente): la función no debe
// hacer nada.
func TestMaybeRollbackFailedAutoupdate_noopWithoutSwapPending(t *testing.T) {
	exePath := fakeBinaryEnv(t, true)
	// No creamos .swap_pending.
	maybeRollbackFailedAutoupdate(exePath)
	if got := readBinary(t, exePath); got != "NEW BINARY v2\n" {
		t.Fatalf("exe alterado sin swap pending: %q", got)
	}
	if got := readBinary(t, exePath+".old"); got != "OLD BINARY v1\n" {
		t.Fatalf(".old alterado sin swap pending: %q", got)
	}
}

// TestMaybeFinalizeAutoupdateBackup_removesOldWhenHealthy cubre el cierre
// limpio del ciclo de autoupdate: si el binario nuevo ya está confirmado
// como healthy (con timestamp posterior al swap), se elimina el `.old` y
// los sidecars para liberar disco.
func TestMaybeFinalizeAutoupdateBackup_removesOldWhenHealthy(t *testing.T) {
	exePath := fakeBinaryEnv(t, true)
	swapTime := time.Now().Add(-15 * time.Minute)
	healthyTime := swapTime.Add(1 * time.Minute)
	writeSidecar(t, exePath, autoupdateSwapPendingFileName, swapTime)
	writeSidecar(t, exePath, autoupdateHealthFileName, healthyTime)

	maybeFinalizeAutoupdateBackup(exePath)

	if _, err := os.Stat(exePath + ".old"); !os.IsNotExist(err) {
		t.Fatal(".old debería estar removido tras finalizar (healthy)")
	}
	if _, err := os.Stat(autoupdateSidecarPath(exePath, autoupdateSwapPendingFileName)); !os.IsNotExist(err) {
		t.Fatal(".swap_pending debería estar removido tras finalizar")
	}
	if _, err := os.Stat(autoupdateSidecarPath(exePath, autoupdateHealthFileName)); !os.IsNotExist(err) {
		t.Fatal(".health debería estar removido tras finalizar")
	}
	// El binario nuevo se conserva.
	if got := readBinary(t, exePath); got != "NEW BINARY v2\n" {
		t.Fatalf("exe fue alterado durante finalize: %q", got)
	}
}

// TestMaybeFinalizeAutoupdateBackup_noopWhenNotHealthy verifica que
// finalize NO toca `.old` si el binario nuevo aún no completó un ciclo
// exitoso. Esto es lo que mantiene la red de seguridad para rollback.
func TestMaybeFinalizeAutoupdateBackup_noopWhenNotHealthy(t *testing.T) {
	exePath := fakeBinaryEnv(t, true)
	writeSidecar(t, exePath, autoupdateSwapPendingFileName, time.Now().Add(-15*time.Minute))
	// No escribimos .health.

	maybeFinalizeAutoupdateBackup(exePath)

	if got := readBinary(t, exePath+".old"); got != "OLD BINARY v1\n" {
		t.Fatalf(".old fue removido sin healthy marker: %q", got)
	}
	if _, err := os.Stat(autoupdateSidecarPath(exePath, autoupdateSwapPendingFileName)); err != nil {
		t.Fatalf(".swap_pending fue removido sin healthy: err=%v", err)
	}
}

// TestWriteAutoupdateSwapPending_writesSidecarAndClearsHealth cubre el
// inicio del ciclo: al escribir .swap_pending, se debe limpiar cualquier
// .health residual de un swap anterior (evita falso "healthy" del nuevo
// que en realidad es del viejo).
func TestWriteAutoupdateSwapPending_writesSidecarAndClearsHealth(t *testing.T) {
	exePath := fakeBinaryEnv(t, false)
	// Sidecar de un swap PREVIO ya finalizado: dejamos .health colgando.
	writeSidecar(t, exePath, autoupdateHealthFileName, time.Now().Add(-2*time.Hour))

	if err := writeAutoupdateSwapPending(exePath); err != nil {
		t.Fatalf("writeAutoupdateSwapPending: %v", err)
	}

	if _, err := os.Stat(autoupdateSidecarPath(exePath, autoupdateSwapPendingFileName)); err != nil {
		t.Fatalf(".swap_pending no fue creado: %v", err)
	}
	if _, err := os.Stat(autoupdateSidecarPath(exePath, autoupdateHealthFileName)); !os.IsNotExist(err) {
		t.Fatal(".health residual NO fue limpiado — riesgo de falso positivo en próximo arranque")
	}
}

// updater_rollback_runtime_e2e_test.go — T1: encadena ciclo fallido + rollback en
// arranque simulado (>10 min sin .health tras swap).
package main

import (
	"net/http"
	"os"
	"testing"
	"time"
)

// TestRunCollectionCycleFailedIngest_thenRollbackOnStartup verifica el contrato
// E2E documentado en AGENT.md §12: un autoupdate reciente cuyo primer ciclo no
// confirma ingesta (HTTP 500) no debe marcar .health; tras el grace period el
// siguiente arranque restaura el binario .old.
func TestRunCollectionCycleFailedIngest_thenRollbackOnStartup(t *testing.T) {
	exePath := fakeBinaryEnv(t, true)
	writeSidecar(t, exePath, autoupdateSwapPendingFileName, time.Now().Add(-30*time.Minute))

	result, _ := runCollectionCycleForTest(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "simulated backend outage", http.StatusInternalServerError)
	})
	if result.IngestAccepted {
		t.Fatal("expected failed ingest (500) so autoupdate health is not confirmed")
	}
	if _, err := os.Stat(autoupdateSidecarPath(exePath, autoupdateHealthFileName)); !os.IsNotExist(err) {
		t.Fatal(".health must not exist on swapped binary env after failed cycle")
	}

	// Simula reinicio del servicio: runAutoUpdater invoca maybeRollbackFailedAutoupdate.
	maybeRollbackFailedAutoupdate(exePath)

	if got := readBinary(t, exePath); got != "OLD BINARY v1\n" {
		t.Fatalf("rollback after failed cycle: exe=%q want OLD BINARY v1", got)
	}
	if _, err := os.Stat(autoupdateSidecarPath(exePath, autoupdateSwapPendingFileName)); !os.IsNotExist(err) {
		t.Fatal(".swap_pending should be cleared after rollback")
	}
}

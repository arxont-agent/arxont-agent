//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/arxont-agent/arxont-agent/internal/energy"
)

// TestApplyEnergyToSnapshotZeroWattsRAP verifica que un intervalo RAPL con
// delta de energía nula (típico en VM o contador estancado) no deje la
// combinación prohibida power_watts=0 con energy_source_type="rapl".
func TestApplyEnergyToSnapshotZeroWattsRAP(t *testing.T) {
	dir := t.TempDir()
	raplPath := filepath.Join(dir, "energy_uj")
	if err := os.WriteFile(raplPath, []byte("5000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	er := energy.NewRAPLReaderForPath(raplPath)
	c := &linuxCollector{
		serverID:     "test-srv",
		energyReader: er,
	}

	startRead, err := er.ReadEnergyReading()
	if err != nil {
		t.Fatalf("read start: %v", err)
	}
	time.Sleep(120 * time.Millisecond)

	snap := &Snapshot{
		CPUUsagePercent: 40.0,
		HardwareID:      "hw-edge-rapl-zero",
	}
	collectStart := time.Now().Add(-500 * time.Millisecond)

	c.applyEnergyToSnapshot(snap, startRead, true, energy.Reading{}, false, collectStart)

	if snap.EnergySourceType == "rapl" && snap.PowerWatts == 0 {
		t.Fatalf("incoherent rapl+0W: %+v", snap)
	}
	if snap.EnergySourceType != "rapl_error" {
		t.Fatalf("esperaba rapl_error con RAPL estancado, got %q power=%v", snap.EnergySourceType, snap.PowerWatts)
	}
}

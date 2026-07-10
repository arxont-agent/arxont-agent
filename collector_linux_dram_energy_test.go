//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/arxont-agent/arxont-agent/internal/energy"
)

func TestApplyEnergyToSnapshotDRAMAvailable(t *testing.T) {
	dir := t.TempDir()
	pkgPath := filepath.Join(dir, "pkg_energy_uj")
	dramPath := filepath.Join(dir, "dram_energy_uj")
	if err := os.WriteFile(pkgPath, []byte("1000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dramPath, []byte("500000\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	er := energy.NewRAPLReaderForPaths(pkgPath, dramPath)
	c := &linuxCollector{energyReader: er}

	startPkg, err := er.ReadEnergyReading()
	if err != nil {
		t.Fatalf("pkg start: %v", err)
	}
	startDRAM, err := er.ReadEnergyReadingForDomain(energy.RAPLDomainDRAM)
	if err != nil {
		t.Fatalf("dram start: %v", err)
	}

	time.Sleep(150 * time.Millisecond)
	if err := os.WriteFile(pkgPath, []byte("2000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dramPath, []byte("1000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	snap := &Snapshot{CPUUsagePercent: 10}
	c.applyEnergyToSnapshot(snap, startPkg, true, startDRAM, true, time.Now().Add(-200*time.Millisecond))

	if snap.EnergySourceType != "rapl" {
		t.Fatalf("package source=%q", snap.EnergySourceType)
	}
	if snap.PowerWatts <= 0 {
		t.Fatalf("package power=%v", snap.PowerWatts)
	}
	if snap.DRAMEnergySourceType != "rapl_dram" {
		t.Fatalf("dram source=%q", snap.DRAMEnergySourceType)
	}
	if snap.DRAMPowerWatts <= 0 || snap.DRAMEnergyJoules <= 0 {
		t.Fatalf("dram metrics: power=%v energy=%v", snap.DRAMPowerWatts, snap.DRAMEnergyJoules)
	}
}

func TestApplyEnergyToSnapshotDRAMUnavailable(t *testing.T) {
	dir := t.TempDir()
	pkgPath := filepath.Join(dir, "energy_uj")
	if err := os.WriteFile(pkgPath, []byte("1000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	er := energy.NewRAPLReaderForPath(pkgPath)
	c := &linuxCollector{energyReader: er}

	startPkg, err := er.ReadEnergyReading()
	if err != nil {
		t.Fatalf("pkg start: %v", err)
	}

	time.Sleep(150 * time.Millisecond)
	if err := os.WriteFile(pkgPath, []byte("3000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	snap := &Snapshot{CPUUsagePercent: 20}
	c.applyEnergyToSnapshot(snap, startPkg, true, energy.Reading{}, false, time.Now().Add(-200*time.Millisecond))

	if snap.EnergySourceType != "rapl" {
		t.Fatalf("package source=%q power=%v", snap.EnergySourceType, snap.PowerWatts)
	}
	if snap.DRAMEnergySourceType != "unavailable" {
		t.Fatalf("dram source=%q want unavailable", snap.DRAMEnergySourceType)
	}
	if snap.DRAMPowerWatts != 0 || snap.DRAMEnergyJoules != 0 {
		t.Fatalf("dram numerics should be zero: power=%v energy=%v", snap.DRAMPowerWatts, snap.DRAMEnergyJoules)
	}
}

func TestApplyEnergyToSnapshotDRAMStagnantStaysUnavailable(t *testing.T) {
	dir := t.TempDir()
	pkgPath := filepath.Join(dir, "pkg_energy_uj")
	dramPath := filepath.Join(dir, "dram_energy_uj")
	if err := os.WriteFile(pkgPath, []byte("9000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dramPath, []byte("1000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	er := energy.NewRAPLReaderForPaths(pkgPath, dramPath)
	c := &linuxCollector{energyReader: er}

	startPkg, _ := er.ReadEnergyReading()
	startDRAM, _ := er.ReadEnergyReadingForDomain(energy.RAPLDomainDRAM)
	time.Sleep(120 * time.Millisecond)

	snap := &Snapshot{}
	c.applyEnergyToSnapshot(snap, startPkg, true, startDRAM, true, time.Now().Add(-500*time.Millisecond))

	if snap.DRAMEnergySourceType != "unavailable" {
		t.Fatalf("stagnant dram should be unavailable, got %q power=%v", snap.DRAMEnergySourceType, snap.DRAMPowerWatts)
	}
}

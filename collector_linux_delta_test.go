//go:build linux

package main

import "testing"

func TestCounterIntervalDelta(t *testing.T) {
	if got := counterIntervalDelta(100, 250); got != 150 {
		t.Fatalf("delta=%d want 150", got)
	}
	if got := counterIntervalDelta(500, 100); got != 100 {
		t.Fatalf("reset delta=%d want 100", got)
	}
}

func TestLinuxCollectorDiskDeltaFirstCycleZero(t *testing.T) {
	c := &linuxCollector{}
	snap := &Snapshot{DiskReadBytes: 1000, DiskWriteBytes: 2000}
	c.ioDelta.applyDiskDelta(snap)
	if snap.DiskReadBytes != 0 || snap.DiskWriteBytes != 0 {
		t.Fatalf("first cycle: read=%d write=%d want 0/0", snap.DiskReadBytes, snap.DiskWriteBytes)
	}
	if !c.ioDelta.diskInitialized || c.ioDelta.prevDiskRead != 1000 || c.ioDelta.prevDiskWrite != 2000 {
		t.Fatalf("prev not seeded: %+v", c.ioDelta)
	}
}

func TestLinuxCollectorDiskDeltaSecondCycle(t *testing.T) {
	c := &linuxCollector{
		ioDelta: hostIODeltaState{
			prevDiskRead:    1000,
			prevDiskWrite:   2000,
			diskInitialized: true,
		},
	}
	snap := &Snapshot{DiskReadBytes: 1500, DiskWriteBytes: 2300}
	c.ioDelta.applyDiskDelta(snap)
	if snap.DiskReadBytes != 500 || snap.DiskWriteBytes != 300 {
		t.Fatalf("got read=%d write=%d want 500/300", snap.DiskReadBytes, snap.DiskWriteBytes)
	}
	if c.ioDelta.prevDiskRead != 1500 || c.ioDelta.prevDiskWrite != 2300 {
		t.Fatalf("prev not updated: %+v", c.ioDelta)
	}
}

func TestLinuxCollectorDiskDeltaCounterReset(t *testing.T) {
	c := &linuxCollector{
		ioDelta: hostIODeltaState{
			prevDiskRead:    9000,
			prevDiskWrite:   8000,
			diskInitialized: true,
		},
	}
	snap := &Snapshot{DiskReadBytes: 120, DiskWriteBytes: 50}
	c.ioDelta.applyDiskDelta(snap)
	if snap.DiskReadBytes != 120 || snap.DiskWriteBytes != 50 {
		t.Fatalf("reset: read=%d write=%d want 120/50", snap.DiskReadBytes, snap.DiskWriteBytes)
	}
}

func TestLinuxCollectorDiskDeltaMultipleCycles(t *testing.T) {
	c := &linuxCollector{}
	accum := []struct{ r, w uint64 }{
		{100, 200},
		{350, 500},
		{400, 700},
	}
	want := []struct{ r, w uint64 }{
		{0, 0},
		{250, 300},
		{50, 200},
	}
	for i, a := range accum {
		snap := &Snapshot{DiskReadBytes: a.r, DiskWriteBytes: a.w}
		c.ioDelta.applyDiskDelta(snap)
		if snap.DiskReadBytes != want[i].r || snap.DiskWriteBytes != want[i].w {
			t.Fatalf("cycle %d: got %d/%d want %d/%d", i, snap.DiskReadBytes, snap.DiskWriteBytes, want[i].r, want[i].w)
		}
	}
}

func TestLinuxCollectorNetworkDeltaFirstCycleZero(t *testing.T) {
	c := &linuxCollector{}
	snap := &Snapshot{}
	c.ioDelta.applyNetworkDelta(snap, 5000, 6000)
	if snap.NetworkRxBytes != 0 || snap.NetworkTxBytes != 0 {
		t.Fatalf("first cycle: rx=%d tx=%d", snap.NetworkRxBytes, snap.NetworkTxBytes)
	}
	if !c.ioDelta.netInitialized || c.ioDelta.prevNetRx != 5000 || c.ioDelta.prevNetTx != 6000 {
		t.Fatalf("prev not seeded: %+v", c.ioDelta)
	}
}

func TestLinuxCollectorNetworkDeltaSecondCycle(t *testing.T) {
	c := &linuxCollector{
		ioDelta: hostIODeltaState{
			prevNetRx:      5000,
			prevNetTx:      6000,
			netInitialized: true,
		},
	}
	snap := &Snapshot{}
	c.ioDelta.applyNetworkDelta(snap, 5200, 6100)
	if snap.NetworkRxBytes != 200 || snap.NetworkTxBytes != 100 {
		t.Fatalf("got rx=%d tx=%d want 200/100", snap.NetworkRxBytes, snap.NetworkTxBytes)
	}
}

func TestLinuxCollectorNetworkDeltaCounterReset(t *testing.T) {
	c := &linuxCollector{
		ioDelta: hostIODeltaState{
			prevNetRx:      1_000_000,
			prevNetTx:      2_000_000,
			netInitialized: true,
		},
	}
	snap := &Snapshot{}
	c.ioDelta.applyNetworkDelta(snap, 42, 7)
	if snap.NetworkRxBytes != 42 || snap.NetworkTxBytes != 7 {
		t.Fatalf("reset: rx=%d tx=%d", snap.NetworkRxBytes, snap.NetworkTxBytes)
	}
}

func TestLinuxCollectorNetworkDeltaMultipleCycles(t *testing.T) {
	c := &linuxCollector{}
	type step struct{ rx, tx, wantRx, wantTx uint64 }
	steps := []step{
		{100, 200, 0, 0},
		{450, 550, 350, 350},
		{500, 800, 50, 250},
	}
	for i, s := range steps {
		snap := &Snapshot{}
		c.ioDelta.applyNetworkDelta(snap, s.rx, s.tx)
		if snap.NetworkRxBytes != s.wantRx || snap.NetworkTxBytes != s.wantTx {
			t.Fatalf("step %d: got %d/%d want %d/%d", i, snap.NetworkRxBytes, snap.NetworkTxBytes, s.wantRx, s.wantTx)
		}
	}
}

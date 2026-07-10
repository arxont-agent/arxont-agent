//go:build linux

package main

import (
	"context"
	"os/exec"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v3/process"
)

func TestRunEphemeralPollTick(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.Command("sleep", "120")
	if err := cmd.Start(); err != nil {
		t.Skip("cannot start sleep for ephemeral tick test:", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = TakeEphemeralProcessesForInventory()
	})

	pid := int32(cmd.Process.Pid)
	prevPIDs := make(map[int32]struct{})
	runEphemeralPollTick(ctx, prevPIDs)

	taken := TakeEphemeralProcessesForInventory()
	found := false
	for _, e := range taken {
		if e.PID == pid {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected PID %d in ephemeral buffer after first tick, got %+v", pid, taken)
	}

	runEphemeralPollTick(ctx, prevPIDs)
	if extra := TakeEphemeralProcessesForInventory(); len(extra) != 0 {
		t.Fatalf("second tick should not re-record same PID, got %+v", extra)
	}
}

func TestResolvePIDNamePathUnknown(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	name, path := resolvePIDNamePath(ctx, nil)
	if name != "[unknown]" || path != "[unknown]" {
		t.Fatalf("nil proc: name=%q path=%q want [unknown]", name, path)
	}

	proc, err := process.NewProcess(999999999)
	if err != nil {
		// gopsutil puede rechazar el handle antes de resolver nombre/ruta.
		return
	}
	name, path = resolvePIDNamePath(ctx, proc)
	if name != "[unknown]" {
		t.Fatalf("name=%q want [unknown]", name)
	}
	if path != "[unknown]" {
		t.Fatalf("path=%q want [unknown]", path)
	}
}

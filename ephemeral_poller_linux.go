//go:build linux

package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/process"
)

const (
	ephemeralPollInterval = 500 * time.Millisecond
	ephemeralMaxAge       = 60 * time.Second
)

// startEphemeralPoller ejecuta micro-barridos cada 500ms para detectar PIDs nuevos (Capa 2).
func startEphemeralPoller(ctx context.Context) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				logError("ephemeral_poller", "panic recuperado en poller de efímeros",
					map[string]interface{}{"panic": fmt.Sprintf("%v", r)})
			}
		}()
		ticker := time.NewTicker(ephemeralPollInterval)
		defer ticker.Stop()
		prevPIDs := make(map[int32]struct{})
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runEphemeralPollTick(ctx, prevPIDs)
			}
		}
	}()
}

func runEphemeralPollTick(ctx context.Context, prevPIDs map[int32]struct{}) {
	tickCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()

	procs, err := process.ProcessesWithContext(tickCtx)
	if err != nil || tickCtx.Err() != nil {
		return
	}

	current := make(map[int32]struct{}, len(procs))
	now := time.Now().UTC()
	for _, proc := range procs {
		if tickCtx.Err() != nil {
			break
		}
		pid := proc.Pid
		current[pid] = struct{}{}
		if _, seen := prevPIDs[pid]; seen {
			continue
		}
		if !isEphemeralNewProcess(tickCtx, proc) {
			continue
		}
		name, path := resolvePIDNamePath(tickCtx, proc)
		RecordEphemeralProcess(pid, name, path, now)
	}

	for pid := range prevPIDs {
		delete(prevPIDs, pid)
	}
	for pid := range current {
		prevPIDs[pid] = struct{}{}
	}
}

// isEphemeralNewProcess devuelve true si el PID es nuevo y lleva menos de ephemeralMaxAge vivo.
// Si CreateTime no está disponible o falla, se incluye de forma conservadora (fail-safe).
func isEphemeralNewProcess(ctx context.Context, proc *process.Process) bool {
	if proc == nil {
		return true
	}
	procCtx, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer cancel()
	createMs, err := proc.CreateTimeWithContext(procCtx)
	if err != nil || createMs <= 0 {
		return true
	}
	createTime := time.Unix(0, createMs*int64(time.Millisecond))
	return time.Since(createTime) < ephemeralMaxAge
}

func resolvePIDNamePath(ctx context.Context, proc *process.Process) (name, path string) {
	if proc == nil {
		return "[unknown]", "[unknown]"
	}
	procCtx, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer cancel()
	if n, err := proc.NameWithContext(procCtx); err == nil && strings.TrimSpace(n) != "" {
		name = strings.TrimSpace(n)
	}
	if exe, err := proc.ExeWithContext(procCtx); err == nil && strings.TrimSpace(exe) != "" {
		path = strings.TrimSpace(exe)
		if name == "" {
			name = filepath.Base(path)
		}
	}
	if name == "" {
		name = "[unknown]"
	}
	if path == "" {
		path = "[unknown]"
	}
	return name, path
}

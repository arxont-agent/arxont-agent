package main

import (
	"context"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v3/process"
)

// agentCPUThrottle reduce la frecuencia de muestreo si el propio proceso del
// agente supera ~2 % de CPU de media durante más de un minuto (Green IT).
type agentCPUThrottle struct {
	mu sync.Mutex

	pid int32

	lastTotal float64
	lastAt    time.Time

	highSince time.Time
	active    bool
	lowStreak int
}

func newAgentCPUThrottle() *agentCPUThrottle {
	return &agentCPUThrottle{pid: int32(os.Getpid())}
}

// adjustIntervalAfterTick devuelve el intervalo efectivo para el siguiente tick
// y una clave de log WARNING si cambió el estado del throttle (activo/restaurado).
func (a *agentCPUThrottle) adjustIntervalAfterTick(ctx context.Context, base time.Duration) (next time.Duration, warnKey string) {
	if base <= 0 {
		return base, ""
	}
	p, err := process.NewProcessWithContext(ctx, a.pid)
	if err != nil {
		return base, ""
	}
	times, err := p.TimesWithContext(ctx)
	if err != nil {
		return base, ""
	}
	now := time.Now()
	total := times.User + times.System

	a.mu.Lock()
	defer a.mu.Unlock()

	if a.lastAt.IsZero() {
		a.lastTotal = total
		a.lastAt = now
		return base, ""
	}
	dt := now.Sub(a.lastAt).Seconds()
	if dt <= 0 {
		return base, ""
	}
	cpuDelta := total - a.lastTotal
	a.lastTotal = total
	a.lastAt = now

	nCPU := runtime.NumCPU()
	if nCPU < 1 {
		nCPU = 1
	}
	pct := 100 * cpuDelta / (dt * float64(nCPU))

	if pct > 2.0 {
		a.lowStreak = 0
		if a.highSince.IsZero() {
			a.highSince = now
		} else if !a.active && now.Sub(a.highSince) >= time.Minute {
			a.active = true
			a.highSince = time.Time{}
			return base * 2, "throttle_activo"
		}
	} else {
		a.highSince = time.Time{}
		if a.active {
			a.lowStreak++
			if a.lowStreak >= 3 {
				a.active = false
				a.lowStreak = 0
				return base, "throttle_restaurado"
			}
			return base * 2, ""
		}
		a.lowStreak = 0
	}
	if a.active {
		return base * 2, ""
	}
	return base, ""
}

// cpuThrottleLogFields construye los campos de log al ajustar el intervalo (old vs new).
func cpuThrottleLogFields(oldInterval, newInterval time.Duration) map[string]any {
	return map[string]any{
		"old_interval": oldInterval.String(),
		"new_interval": newInterval.String(),
	}
}

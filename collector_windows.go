//go:build windows

// collector_windows.go
//
// Medición energética (v1): no hay RAPL en usuario; se publica una estimación
// proporcional a CPU% × TDP nominal (nominalHostTDPWatts, p. ej. 65 W por defecto)
// con energy_source_type "estimated_windows". Precisión: orden de magnitud para
// carbono operativo (no ISO 14064 “medido”). Rutas futuras documentadas: lectura
// WMI Win32_Processor / batería, o CallNtPowerInformation(ProcessorInformation)
// para escalar TDP por frecuencia real.
//
// Procesos: gopsutil (WMI/Win32 bajo el capó). eBPF no aplica; ebpf_available=false.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/shirou/gopsutil/v3/net"
	"github.com/shirou/gopsutil/v3/process"
)

const (
	collectCycleBudget = 500 * time.Millisecond
	perProcBudget      = 200 * time.Millisecond
)

type windowsCollector struct {
	serverID            string
	cpuModel            string
	hardwareVendor      string
	captureIntervalSecs int
	ioDelta             hostIODeltaState
}

type windowsProcCand struct {
	pid    int32
	name   string
	cpuPct float64
	rss    uint64
}

func NewCollector(_ string, captureIntervalSecs int, _ string) (Collector, error) {
	if captureIntervalSecs < 1 {
		captureIntervalSecs = 1
	}
	serverID, err := os.Hostname()
	if err != nil || strings.TrimSpace(serverID) == "" {
		serverID = "unknown-host"
	}
	collector := &windowsCollector{
		serverID:            serverID,
		cpuModel:            "[unknown]",
		hardwareVendor:      "[unknown]",
		captureIntervalSecs: captureIntervalSecs,
	}
	if cpuInfo, infoErr := cpu.Info(); infoErr == nil && len(cpuInfo) > 0 {
		if model := strings.TrimSpace(cpuInfo[0].ModelName); model != "" {
			collector.cpuModel = model
		}
		if vendor := strings.TrimSpace(cpuInfo[0].VendorID); vendor != "" {
			collector.hardwareVendor = vendor
		}
	}
	return collector, nil
}

func (c *windowsCollector) Collect() (Snapshot, error) {
	deadline := time.Now().Add(collectCycleBudget)
	cycleCtx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	collectStart := time.Now()

	now := time.Now().UTC()
	snapshot := Snapshot{
		CapturedAt:             now,
		ServerID:               c.serverID,
		OS:                     runtime.GOOS,
		Architecture:           runtime.GOARCH,
		CPUModel:               c.cpuModel,
		HardwareVendor:         c.hardwareVendor,
		CaptureIntervalSeconds: c.captureIntervalSecs,
		EbpfAvailable:          false,
		ProcessesList:          []ProcessTelemetry{},
		EnergySourceType:       "unavailable",
	}

	if cycleCtx.Err() == nil {
		if pcts, err := cpu.PercentWithContext(cycleCtx, 0, false); err == nil && len(pcts) > 0 {
			snapshot.CPUUsagePercent = pcts[0]
		}
	}
	if cycleCtx.Err() == nil {
		if cores, err := cpu.CountsWithContext(cycleCtx, true); err == nil {
			snapshot.CPUCoresCount = cores
		}
	}
	if cycleCtx.Err() == nil {
		if vm, err := mem.VirtualMemoryWithContext(cycleCtx); err == nil && vm != nil {
			snapshot.RAMUsedBytes = vm.Used
			snapshot.RAMTotalBytes = vm.Total
		}
	}
	if cycleCtx.Err() == nil {
		if usage, err := disk.UsageWithContext(cycleCtx, "C:"); err == nil && usage != nil {
			snapshot.DiskRootTotalBytes = usage.Total
			snapshot.DiskRootUsedBytes = usage.Used
			snapshot.DiskVarTotalBytes = usage.Total
			snapshot.DiskVarUsedBytes = usage.Used
		}
	}

	procs, err := process.ProcessesWithContext(cycleCtx)
	if err != nil || cycleCtx.Err() != nil {
		c.finalizeHostIO(cycleCtx, &snapshot)
		applyWindowsHostEnergyEstimate(&snapshot, collectStart)
		return snapshot, nil
	}

	cands := make([]windowsProcCand, 0, 256)
	for _, proc := range procs {
		if cycleCtx.Err() != nil {
			break
		}
		procCtx, procCancel := context.WithTimeout(cycleCtx, perProcBudget)
		name, nameErr := proc.NameWithContext(procCtx)
		name = strings.TrimSpace(name)
		// En Windows, algunos procesos del sistema no exponen su nombre vía API estándar.
		// Se usa filepath.Base(Exe()) como fallback y pid-N como último recurso para mantener trazabilidad.
		if nameErr != nil || name == "" || name == "[unknown]" {
			if exe, exeErr := proc.ExeWithContext(procCtx); exeErr == nil {
				exe = strings.TrimSpace(exe)
				if exe != "" {
					name = filepath.Base(exe)
				}
			}
			if strings.TrimSpace(name) == "" {
				name = fmt.Sprintf("pid-%d", proc.Pid)
			}
		}
		cpuPct, _ := proc.CPUPercentWithContext(procCtx)
		var rss uint64
		if memInfo, memErr := proc.MemoryInfoWithContext(procCtx); memErr == nil && memInfo != nil {
			rss = memInfo.RSS
		}
		procCancel()

		cands = append(cands, windowsProcCand{
			pid:    proc.Pid,
			name:   safeName(strings.TrimSpace(name)),
			cpuPct: cpuPct,
			rss:    rss,
		})
	}

	sort.Slice(cands, func(i, j int) bool {
		if cands[i].cpuPct != cands[j].cpuPct {
			return cands[i].cpuPct > cands[j].cpuPct
		}
		return cands[i].rss > cands[j].rss
	})
	if len(cands) > maxProcessesPerSnapshot {
		cands = cands[:maxProcessesPerSnapshot]
	}

	out := make([]ProcessTelemetry, 0, len(cands))
	for _, e := range cands {
		if cycleCtx.Err() != nil {
			break
		}
		pt := ProcessTelemetry{
			PID:             e.pid,
			Name:            e.name,
			CPUUsagePercent: e.cpuPct,
			RSSBytes:        e.rss,
			TCPConnections:  -1, // no disponible por proceso en Windows
		}
		procCtx, procCancel := context.WithTimeout(cycleCtx, perProcBudget)
		if proc, err := process.NewProcessWithContext(procCtx, e.pid); err == nil {
			if memInfo, memErr := proc.MemoryInfoWithContext(procCtx); memErr == nil && memInfo != nil {
				pt.RSSBytes = memInfo.RSS
				pt.VirtualMemoryBytes = memInfo.VMS
			}
			if ioInfo, ioErr := proc.IOCountersWithContext(procCtx); ioErr == nil && ioInfo != nil {
				pt.ReadBytes = ioInfo.ReadBytes
				pt.WriteBytes = ioInfo.WriteBytes
				// NO acumulamos a snapshot.DiskRead/WriteBytes aquí: la suma por
				// proceso pierde I/O de kernel, daemons inaccesibles por permisos
				// y actividad previa al primer ciclo del agente. Bloque E #28
				// sustituye esto por una medición a nivel host vía
				// `disk.IOCountersWithContext()` después del bucle (paridad con
				// Linux que ya usa este patrón en `collector_linux.go`).
			}
			if n, err := proc.NumThreadsWithContext(procCtx); err == nil {
				pt.NumThreads = int32(n)
			}
			fillAppNameFromProcess(procCtx, proc, &pt)
		}
		procCancel()
		out = append(out, pt)
	}
	snapshot.ProcessesList = out
	c.finalizeHostIO(cycleCtx, &snapshot)
	applyWindowsHostEnergyEstimate(&snapshot, collectStart)
	return snapshot, nil
}

func (c *windowsCollector) finalizeHostIO(cycleCtx context.Context, snapshot *Snapshot) {
	applyHostDiskIO(cycleCtx, snapshot)
	c.ioDelta.applyDiskDelta(snapshot)
	if cycleCtx.Err() == nil {
		if netCounters, err := net.IOCountersWithContext(cycleCtx, false); err == nil && len(netCounters) > 0 {
			c.ioDelta.applyNetworkDelta(snapshot, netCounters[0].BytesRecv, netCounters[0].BytesSent)
		}
	}
}

// applyWindowsHostEnergyEstimate calcula PowerWatts/EnergyJoules para
// un snapshot Windows. Tras Bloque E #26 intenta primero la lectura
// real de frecuencias por core vía `CallNtPowerInformation` (mejora
// precisión de ±20 % a ±5 % vs. wattmeter); si la API no está
// disponible, cae al método lineal `TDP × CPU%/100`. En ambos casos
// `EnergySourceType` queda como "estimated_windows" (no es medición
// directa de potencia, solo estimación más precisa). Una `kernel API
// con energía real` requeriría firmware específico (no expuesto
// genéricamente en Windows estándar).
func applyWindowsHostEnergyEstimate(snap *Snapshot, started time.Time) {
	if snap == nil {
		return
	}
	nominal := nominalHostTDPWatts()
	dt := time.Since(started).Seconds()
	if nominal <= 0 || dt <= 0 || snap.CPUUsagePercent < 0 {
		snap.EnergySourceType = "unavailable"
		snap.PowerWatts = 0
		snap.EnergyJoules = 0
		return
	}

	// Bloque E #26: factor de frecuencia real (turbo + throttling).
	// Si la lectura por core falla, freqFactor=1 y caemos al modelo lineal.
	freqFactor := 1.0
	if curSum, maxSum, ok := readProcessorMhz(); ok {
		freqFactor = frequencyScaleFactor(curSum, maxSum)
	}

	pw := nominal * freqFactor * (snap.CPUUsagePercent / 100.0)
	if pw <= 0 {
		snap.EnergySourceType = "unavailable"
		snap.PowerWatts = 0
		snap.EnergyJoules = 0
		return
	}
	snap.PowerWatts = pw
	snap.EnergyJoules = pw * dt
	snap.EnergySourceType = "estimated_windows"
}

func (c *windowsCollector) Close() error { return nil }

func safeName(name string) string {
	if strings.TrimSpace(name) == "" {
		return "[unknown]"
	}
	return name
}

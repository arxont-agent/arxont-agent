//go:build darwin

// collector_darwin.go
//
// Medición energética (v1): sin acceso IOKit/SMC firmado en este binario portable;
// se usa la misma estimación (CPU% × TDP nominal) que el backend aplicaría como
// "estimated_cpu", marcada como energy_source_type "estimated_macos" para trazabilidad
// en PDF ejecutivo. Precisión: heurística (± orden de magnitud).
//
// Rutas futuras (comentario de producto): Apple Silicon — claves SMC tipo PSTR vía IOKit;
// Intel — sysctl hw.cpufrequency vs hw.cpufrequency_max como factor de escala sobre TDP;
// termal MSAcpi como proxy solo si hay correlación calibrada por modelo.
//
// Procesos: gopsutil. eBPF no aplica; ebpf_available=false.
package main

import (
	"context"
	"os"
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

// tcpConnectionsByPID obtiene todas las conexiones TCP del sistema (timeout 50 ms)
// y devuelve un mapa PID → recuento. ConnectionsPidWithContext no existe en gopsutil v3.24.5.
func tcpConnectionsByPID(ctx context.Context) map[int32]int32 {
	connCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	allConns, err := net.ConnectionsWithContext(connCtx, "tcp")
	if err != nil {
		return nil
	}
	counts := make(map[int32]int32, len(allConns)/4+1)
	for _, c := range allConns {
		if c.Pid > 0 {
			counts[c.Pid]++
		}
	}
	return counts
}

type darwinCollector struct {
	serverID            string
	cpuModel            string
	hardwareVendor      string
	captureIntervalSecs int
	ioDelta             hostIODeltaState
}

type darwinProcCand struct {
	pid    int32
	name   string
	cpuPct float64
	rss    uint64
}

func nominalHostTDPDarwin() float64 {
	if runtime.GOARCH == "arm64" {
		return 40
	}
	return nominalHostTDPWatts()
}

func NewCollector(_ string, captureIntervalSecs int, _ string) (Collector, error) {
	if captureIntervalSecs < 1 {
		captureIntervalSecs = 1
	}
	serverID, err := os.Hostname()
	if err != nil || strings.TrimSpace(serverID) == "" {
		serverID = "unknown-host"
	}
	dc := &darwinCollector{
		serverID:            serverID,
		cpuModel:            "[unknown]",
		hardwareVendor:      "[unknown]",
		captureIntervalSecs: captureIntervalSecs,
	}
	if cpuInfo, infoErr := cpu.Info(); infoErr == nil && len(cpuInfo) > 0 {
		if model := strings.TrimSpace(cpuInfo[0].ModelName); model != "" {
			dc.cpuModel = model
		}
		if vendor := strings.TrimSpace(cpuInfo[0].VendorID); vendor != "" {
			dc.hardwareVendor = vendor
		}
	}
	return dc, nil
}

func (c *darwinCollector) Collect() (Snapshot, error) {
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
		if usage, err := disk.UsageWithContext(cycleCtx, "/"); err == nil && usage != nil {
			snapshot.DiskRootTotalBytes = usage.Total
			snapshot.DiskRootUsedBytes = usage.Used
			snapshot.DiskVarTotalBytes = usage.Total
			snapshot.DiskVarUsedBytes = usage.Used
		}
	}
	procs, err := process.ProcessesWithContext(cycleCtx)
	if err != nil || cycleCtx.Err() != nil {
		c.finalizeHostIO(cycleCtx, &snapshot)
		applyDarwinHostEnergyEstimate(&snapshot, collectStart)
		return snapshot, nil
	}

	cands := make([]darwinProcCand, 0, 256)
	for _, proc := range procs {
		if cycleCtx.Err() != nil {
			break
		}
		procCtx, procCancel := context.WithTimeout(cycleCtx, perProcBudget)
		name, _ := proc.NameWithContext(procCtx)
		cpuPct, _ := proc.CPUPercentWithContext(procCtx)
		var rss uint64
		if memInfo, memErr := proc.MemoryInfoWithContext(procCtx); memErr == nil && memInfo != nil {
			rss = memInfo.RSS
		}
		procCancel()

		cands = append(cands, darwinProcCand{
			pid:    proc.Pid,
			name:   safeNameDarwin(strings.TrimSpace(name)),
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

	tcpByPID := tcpConnectionsByPID(cycleCtx)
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
				// (System Integrity Protection) y actividad previa al primer
				// ciclo del agente. Bloque E #28 sustituye esto por una medición
				// a nivel host vía `disk.IOCountersWithContext()` después del
				// bucle (paridad con Linux que ya usa este patrón).
			}
			if n, err := proc.NumThreadsWithContext(procCtx); err == nil {
				pt.NumThreads = int32(n)
			}
			if tcpByPID != nil {
				pt.TCPConnections = tcpByPID[proc.Pid]
			}
			fillAppNameFromProcess(procCtx, proc, &pt)
		}
		procCancel()
		out = append(out, pt)
	}
	snapshot.ProcessesList = out
	c.finalizeHostIO(cycleCtx, &snapshot)
	applyDarwinHostEnergyEstimate(&snapshot, collectStart)
	return snapshot, nil
}

func (c *darwinCollector) finalizeHostIO(cycleCtx context.Context, snapshot *Snapshot) {
	applyHostDiskIO(cycleCtx, snapshot)
	c.ioDelta.applyDiskDelta(snapshot)
	if cycleCtx.Err() == nil {
		if netCounters, err := net.IOCountersWithContext(cycleCtx, false); err == nil && len(netCounters) > 0 {
			c.ioDelta.applyNetworkDelta(snapshot, netCounters[0].BytesRecv, netCounters[0].BytesSent)
		}
	}
}

// applyDarwinHostEnergyEstimate calcula PowerWatts/EnergyJoules para
// un snapshot macOS. Tras Bloque E #27 detecta el modelo Apple Silicon
// vía `sysctl hw.model` y aplica el TDP específico del modelo
// (mejora la precisión de ±25 % a ±10 %). Para Macs Intel y modelos
// Apple posteriores a esta versión del agente, cae al
// `nominalHostTDPDarwin()` previo.
//
// Por qué seguimos como "estimated_macos" y no "measured_macos":
// macOS NO expone API pública sin root para potencia real. powermetrics
// requiere sudo, IOReportCreateSubscription es API privada inestable.
// Hasta que Apple exponga un equivalente a RAPL, esto sigue siendo
// estimación — solo que más precisa.
func applyDarwinHostEnergyEstimate(snap *Snapshot, started time.Time) {
	if snap == nil {
		return
	}

	// Bloque E #27: TDP específico por modelo Apple Silicon. Si no se
	// reconoce el modelo, cae al genérico (mismo comportamiento previo).
	var nominal float64
	if tdp, ok := detectAppleSiliconTDP(); ok {
		nominal = tdp
	} else {
		nominal = nominalHostTDPDarwin()
	}

	dt := time.Since(started).Seconds()
	pw := nominal * (snap.CPUUsagePercent / 100.0)
	if pw <= 0 || dt <= 0 {
		snap.EnergySourceType = "unavailable"
		snap.PowerWatts = 0
		snap.EnergyJoules = 0
		return
	}
	snap.PowerWatts = pw
	snap.EnergyJoules = pw * dt
	snap.EnergySourceType = "estimated_macos"
}

func (c *darwinCollector) Close() error { return nil }

func safeNameDarwin(name string) string {
	if strings.TrimSpace(name) == "" {
		return "[unknown]"
	}
	return name
}

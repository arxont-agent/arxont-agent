//go:build linux

// collector_linux.go
//
// Implementación Linux del recolector de telemetría cruda (gopsutil + eBPF) y
// medición energética por internal/energy: RAPL package y opcionalmente dram
// entre inicio y fin de Collect, o TDP estático × CPU%.
//
// Disco y red: los contadores del kernel son acumulativos desde boot; este colector
// convierte a delta por intervalo (fuente de verdad para ingesta y buffer local).
// El primer ciclo tras arranque reporta 0 en disco/red. El heartbeat de seguridad
// mantiene su propio netAccum en sender.go sin compartir estado.
package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/arxont-agent/arxont-agent/internal/ebpf"
	"github.com/arxont-agent/arxont-agent/internal/energy"
	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/shirou/gopsutil/v3/net"
	"github.com/shirou/gopsutil/v3/process"
	"golang.org/x/sys/unix"
)

const (
	collectCycleBudget = 500 * time.Millisecond
	perProcBudgetLinux = 80 * time.Millisecond
)

// procLightRow es una fila mínima previa al ordenamiento (solo CPU/RSS para ranking).
type procLightRow struct {
	pid    int32
	name   string
	cpuPct float64
	rss    uint64
}

// enrichTopProcessesFromLightRows enriquece num_threads, I/O y TCP solo sobre el top N ya seleccionado.
func enrichTopProcessesFromLightRows(cycleCtx context.Context, rows []procLightRow) []ProcessTelemetry {
	tcpByPID := tcpConnectionsByPID(cycleCtx)
	out := make([]ProcessTelemetry, 0, len(rows))
	for _, e := range rows {
		if cycleCtx.Err() != nil {
			break
		}
		nm := strings.TrimSpace(e.name)
		if nm == "" {
			nm = "[unknown]"
		}
		pt := ProcessTelemetry{
			PID:             e.pid,
			Name:            nm,
			CPUUsagePercent: e.cpuPct,
			RSSBytes:        e.rss,
		}
		procCtx, procCancel := context.WithTimeout(cycleCtx, perProcBudgetLinux)
		if proc, err := process.NewProcessWithContext(procCtx, e.pid); err == nil {
			if memInfo, memErr := proc.MemoryInfoWithContext(procCtx); memErr == nil && memInfo != nil {
				pt.RSSBytes = memInfo.RSS
				pt.VirtualMemoryBytes = memInfo.VMS
			}
			if ioInfo, ioErr := proc.IOCountersWithContext(procCtx); ioErr == nil && ioInfo != nil {
				pt.ReadBytes = ioInfo.ReadBytes
				pt.WriteBytes = ioInfo.WriteBytes
			}
			if n, err := proc.NumThreadsWithContext(procCtx); err == nil {
				pt.NumThreads = n
			}
			if tcpByPID != nil {
				pt.TCPConnections = tcpByPID[proc.Pid]
			}
			fillAppNameFromProcess(procCtx, proc, &pt)
		}
		procCancel()
		out = append(out, pt)
	}
	return out
}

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

type linuxCollector struct {
	serverID            string
	cpuModel            string
	hardwareVendor      string
	captureIntervalSecs int
	tracker             *ebpf.CPUTracker
	prevCPU             map[uint32]uint64
	prevAt              time.Time
	nameCache           map[int32]string
	lastProcesses       []ProcessTelemetry
	energyReader        *energy.Reader
	ioDelta             hostIODeltaState
}

func NewCollector(ebpfObjectPath string, captureIntervalSecs int, operationalMode string) (Collector, error) {
	mode := resolveAgentMode(operationalMode)
	serverID, err := os.Hostname()
	if err != nil || strings.TrimSpace(serverID) == "" {
		serverID = "unknown-host"
	}

	if captureIntervalSecs < 1 {
		captureIntervalSecs = 1
	}
	c := &linuxCollector{
		serverID:            serverID,
		cpuModel:            "[unknown]",
		hardwareVendor:      "[unknown]",
		captureIntervalSecs: captureIntervalSecs,
		prevCPU:             map[uint32]uint64{},
		prevAt:              time.Now(),
		nameCache:           map[int32]string{},
		lastProcesses:       []ProcessTelemetry{},
	}
	if cpuInfo, infoErr := cpu.Info(); infoErr == nil && len(cpuInfo) > 0 {
		if model := strings.TrimSpace(cpuInfo[0].ModelName); model != "" {
			c.cpuModel = model
		}
		if vendor := strings.TrimSpace(cpuInfo[0].VendorID); vendor != "" {
			c.hardwareVendor = vendor
		}
	}

	if mode == agentModeTelemetria {
		tracker, trackerErr := ebpf.NewCPUTracker(ebpfObjectPath)
		if trackerErr != nil {
			kernelRelease := ""
			var uts unix.Utsname
			if err := unix.Uname(&uts); err == nil {
				kernelRelease = strings.TrimRight(string(uts.Release[:]), "\x00")
			}
			slog.Warn("eBPF no disponible; procesos vía gopsutil (sin atribución eBPF)",
				"error", trackerErr.Error(),
				"kernel_release", kernelRelease,
				"ebpf_object_path", ebpfObjectPath,
				"clasificacion", classifyEbpfInitFailure(trackerErr),
			)
		} else {
			c.tracker = tracker
		}
	} else {
		slog.Info("modo auditoria: eBPF omitido (no requiere permisos root/CAP_BPF)")
	}

	er, errEnergy := energy.NewReader(mode)
	if errEnergy != nil {
		slog.Info("fuente de energía para telemetría (auditoría de arranque)",
			"energy_source_type", "unavailable",
			"error", errEnergy.Error(),
		)
	} else {
		c.energyReader = er
		src := string(er.Source())
		switch er.Source() {
		case energy.SourceRAPL:
			src = "rapl"
		case energy.SourceStaticTDP:
			src = "tdp_static"
		}
		slog.Info("fuente de energía para telemetría (auditoría de arranque)",
			"energy_source_type", src,
			"reader_source", string(er.Source()),
		)
	}

	return c, nil
}

func (c *linuxCollector) Collect() (snapshot Snapshot, err error) {
	// Métricas agregadas de CPU/RAM/disco/red del host: gopsutil (portable).
	// Reparto fino por proceso en Linux: eBPF + enriquecimiento gopsutil por PID.
	deadline := time.Now().Add(collectCycleBudget)
	cycleCtx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	defer func() {
		rem := time.Until(deadline)
		if rem <= 0 {
			return
		}
		pctx, pcancel := context.WithTimeout(context.Background(), rem)
		defer pcancel()
		c.pruneStaleNameCache(pctx)
	}()

	collectStart := time.Now()
	var raplStartPkg, raplStartDRAM energy.Reading
	var haveRaplStartPkg, haveRaplStartDRAM bool
	if c.energyReader != nil && c.energyReader.Source() == energy.SourceRAPL {
		var e error
		raplStartPkg, e = c.energyReader.ReadEnergyReading()
		haveRaplStartPkg = e == nil
		if c.energyReader.HasRAPLDomain(energy.RAPLDomainDRAM) {
			raplStartDRAM, e = c.energyReader.ReadEnergyReadingForDomain(energy.RAPLDomainDRAM)
			haveRaplStartDRAM = e == nil
		}
	}
	defer func() {
		c.applyEnergyToSnapshot(&snapshot, raplStartPkg, haveRaplStartPkg, raplStartDRAM, haveRaplStartDRAM, collectStart)
	}()

	now := time.Now().UTC()
	snapshot = Snapshot{
		CapturedAt:             now,
		ServerID:               c.serverID,
		OS:                     runtime.GOOS,
		Architecture:           runtime.GOARCH,
		CPUModel:               c.cpuModel,
		HardwareVendor:         c.hardwareVendor,
		CaptureIntervalSeconds: c.captureIntervalSecs,
		EbpfAvailable:          false,
		ProcessesList:          []ProcessTelemetry{},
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
	applyHostDiskIO(cycleCtx, &snapshot)
	c.ioDelta.applyDiskDelta(&snapshot)
	if cycleCtx.Err() == nil {
		if usage, err := disk.UsageWithContext(cycleCtx, "/"); err == nil && usage != nil {
			snapshot.DiskRootTotalBytes = usage.Total
			snapshot.DiskRootUsedBytes = usage.Used
		}
	}
	if cycleCtx.Err() == nil {
		if usage, err := disk.UsageWithContext(cycleCtx, "/var"); err == nil && usage != nil {
			snapshot.DiskVarTotalBytes = usage.Total
			snapshot.DiskVarUsedBytes = usage.Used
		} else if snapshot.DiskRootTotalBytes > 0 {
			snapshot.DiskVarTotalBytes = snapshot.DiskRootTotalBytes
			snapshot.DiskVarUsedBytes = snapshot.DiskRootUsedBytes
		}
	}
	if cycleCtx.Err() == nil {
		if netCounters, err := net.IOCountersWithContext(cycleCtx, false); err == nil && len(netCounters) > 0 {
			c.ioDelta.applyNetworkDelta(&snapshot, netCounters[0].BytesRecv, netCounters[0].BytesSent)
		}
	}

	if c.tracker == nil {
		c.fillProcessesListGopsutil(cycleCtx, &snapshot, maxProcessesPerSnapshot)
		return snapshot, nil
	}

	if cycleCtx.Err() != nil {
		return snapshot, nil
	}

	currentCPU, err := c.tracker.SnapshotCPUTime()
	if err != nil {
		slog.Warn("lectura mapa eBPF falló; fallback gopsutil este ciclo",
			"error", err.Error(),
			"clasificacion", "iteracion_mapa_o_kernel",
		)
		c.fillProcessesListGopsutil(cycleCtx, &snapshot, maxProcessesPerSnapshot)
		return snapshot, nil
	}
	if len(c.prevCPU) == 0 {
		c.prevCPU = currentCPU
		c.prevAt = now
		snapshot.EbpfAvailable = true
		return snapshot, nil
	}

	elapsedNs := uint64(now.Sub(c.prevAt).Nanoseconds())
	c.prevAt = now
	if elapsedNs == 0 {
		c.prevCPU = currentCPU
		return snapshot, nil
	}

	type ebpfProcCand struct {
		pid     uint32
		cycles  uint64
		cpuPct  float64
		name    string
		appName string
	}
	cands := make([]ebpfProcCand, 0, len(currentCPU))
	for pid, current := range currentCPU {
		if cycleCtx.Err() != nil {
			break
		}
		previous := c.prevCPU[pid]
		if current <= previous {
			continue
		}
		cycles := current - previous
		cpuPct := (float64(cycles) / float64(elapsedNs)) * 100.0
		if snapshot.CPUCoresCount > 0 {
			cpuPct = cpuPct / float64(snapshot.CPUCoresCount)
		}
		name := "[unknown]"
		var appName string
		procCtx, procCancel := context.WithTimeout(cycleCtx, perProcBudgetLinux)
		if proc, err := process.NewProcessWithContext(procCtx, int32(pid)); err == nil {
			name, appName = c.resolveProcessIdentity(procCtx, proc)
		}
		procCancel()
		cands = append(cands, ebpfProcCand{pid: pid, cycles: cycles, cpuPct: cpuPct, name: name, appName: appName})
	}
	c.prevCPU = currentCPU

	sort.Slice(cands, func(i, j int) bool {
		return cands[i].cpuPct > cands[j].cpuPct
	})
	if len(cands) > maxProcessesPerSnapshot {
		cands = cands[:maxProcessesPerSnapshot]
	}

	tcpByPID := tcpConnectionsByPID(cycleCtx)
	processes := make([]ProcessTelemetry, 0, len(cands))
	for _, cand := range cands {
		if cycleCtx.Err() != nil {
			break
		}
		procCtx, procCancel := context.WithTimeout(cycleCtx, perProcBudgetLinux)
		proc, err := process.NewProcessWithContext(procCtx, int32(cand.pid))
		if err != nil {
			procCancel()
			continue
		}
		telemetry := ProcessTelemetry{
			PID:             int32(cand.pid),
			Name:            cand.name,
			AppName:         cand.appName,
			CPUUsagePercent: cand.cpuPct,
			CPUUsageCycles:  cand.cycles,
		}
		if memInfo, _ := proc.MemoryInfoWithContext(procCtx); memInfo != nil {
			telemetry.RSSBytes = memInfo.RSS
			telemetry.VirtualMemoryBytes = memInfo.VMS
		}
		if ioInfo, _ := proc.IOCountersWithContext(procCtx); ioInfo != nil {
			telemetry.ReadBytes = ioInfo.ReadBytes
			telemetry.WriteBytes = ioInfo.WriteBytes
		}
		if n, err := proc.NumThreadsWithContext(procCtx); err == nil {
			telemetry.NumThreads = n
		}
		if tcpByPID != nil {
			telemetry.TCPConnections = tcpByPID[proc.Pid]
		}
		if telemetry.AppName == "" {
			fillAppNameFromProcess(procCtx, proc, &telemetry)
		}
		procCancel()
		processes = append(processes, telemetry)
	}

	if len(processes) == 0 && len(c.lastProcesses) > 0 {
		// Si el ciclo actual quedó vacío por timeout/efímero, reutilizar último snapshot.
		processes = append([]ProcessTelemetry(nil), c.lastProcesses...)
	} else if len(processes) > 0 {
		c.lastProcesses = append([]ProcessTelemetry(nil), processes...)
	}
	snapshot.ProcessesList = processes
	snapshot.EbpfAvailable = true

	return snapshot, nil
}

// applyEnergyToSnapshot completa potencia y energía del intervalo de recolección.
// Los degradados desde RAPL package (p. ej. 0 W) usan rapl_error; DRAM ausente o
// no fiable deja dram_energy_source_type=unavailable sin afectar la señal CPU.
func (c *linuxCollector) applyEnergyToSnapshot(
	snap *Snapshot,
	raplStartPkg energy.Reading,
	haveRaplStartPkg bool,
	raplStartDRAM energy.Reading,
	haveRaplStartDRAM bool,
	collectStart time.Time,
) {
	if snap == nil {
		return
	}
	snap.DRAMEnergySourceType = "unavailable"

	if c.energyReader == nil {
		snap.EnergySourceType = "unavailable"
		return
	}
	switch c.energyReader.Source() {
	case energy.SourceRAPL:
		const raplErr = "rapl_error"
		if !haveRaplStartPkg {
			snap.EnergySourceType = raplErr
			return
		}
		endPkg, e2 := c.energyReader.ReadEnergyReading()
		if e2 != nil {
			slog.Debug("energy degraded: RAPL lectura final falló", "hardware_id", strings.TrimSpace(snap.HardwareID), "error", e2.Error())
			snap.EnergySourceType = raplErr
			return
		}
		pw, e3 := energy.ComputePowerWatts(raplStartPkg, endPkg)
		if e3 != nil {
			slog.Debug("energy degraded: RAPL cálculo de potencia falló", "hardware_id", strings.TrimSpace(snap.HardwareID), "error", e3.Error())
			snap.EnergySourceType = raplErr
			return
		}
		hw := strings.TrimSpace(snap.HardwareID)
		raplInterval := endPkg.Timestamp.Sub(raplStartPkg.Timestamp)

		// Invariante: nunca enviar energy_source_type="rapl" con power_watts≤0; usar rapl_error
		// para que el backend no use esas lecturas como base de TDP dinámico (UpdateHostTDPBaseFromRecentRAPL).
		if pw < 0 {
			slog.Debug("energy degraded: RAPL potencia negativa", "hardware_id", hw, "power_watts", pw)
			snap.EnergySourceType = raplErr
			return
		}
		if pw == 0 {
			slog.Debug("energy degraded: RAPL potencia cero", "hardware_id", hw, "rapl_interval", raplInterval.String())
			snap.EnergySourceType = raplErr
			return
		}

		snap.PowerWatts = pw
		deltaUJ := endPkg.EnergyMicroJoules - raplStartPkg.EnergyMicroJoules
		snap.EnergyJoules = float64(deltaUJ) / 1e6
		snap.EnergySourceType = "rapl"
		c.applyRAPLDramToSnapshot(snap, raplStartDRAM, haveRaplStartDRAM)
	case energy.SourceStaticTDP:
		dt := time.Since(collectStart).Seconds()
		tdp := c.energyReader.StaticTDPWatts()
		pw := tdp * (snap.CPUUsagePercent / 100.0)
		snap.EnergySourceType = "tdp_static"
		if pw > 0 && dt > 0 {
			snap.PowerWatts = pw
			snap.EnergyJoules = pw * dt
		}
	default:
		snap.EnergySourceType = "unavailable"
	}
}

// applyRAPLDramToSnapshot rellena métricas DRAM cuando el dominio RAPL dram existe.
func (c *linuxCollector) applyRAPLDramToSnapshot(snap *Snapshot, raplStartDRAM energy.Reading, haveRaplStartDRAM bool) {
	if snap == nil || c.energyReader == nil || !c.energyReader.HasRAPLDomain(energy.RAPLDomainDRAM) {
		return
	}
	if !haveRaplStartDRAM {
		return
	}
	endDRAM, err := c.energyReader.ReadEnergyReadingForDomain(energy.RAPLDomainDRAM)
	if err != nil {
		slog.Debug("energy degraded: RAPL DRAM lectura final falló", "hardware_id", strings.TrimSpace(snap.HardwareID), "error", err.Error())
		return
	}
	pw, err := energy.ComputePowerWatts(raplStartDRAM, endDRAM)
	if err != nil || pw <= 0 {
		slog.Debug("energy degraded: RAPL DRAM no usable", "hardware_id", strings.TrimSpace(snap.HardwareID), "error", errStringEnergy(err))
		return
	}
	snap.DRAMPowerWatts = pw
	deltaUJ := endDRAM.EnergyMicroJoules - raplStartDRAM.EnergyMicroJoules
	snap.DRAMEnergyJoules = float64(deltaUJ) / 1e6
	snap.DRAMEnergySourceType = "rapl_dram"
}

func errStringEnergy(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func classifyEbpfInitFailure(err error) string {
	if err == nil {
		return ""
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "permission") || strings.Contains(s, "operation not permitted") {
		return "permisos_insuficientes"
	}
	if strings.Contains(s, "memlock") || strings.Contains(s, "rlimit") {
		return "rlimit_memlock"
	}
	if strings.Contains(s, "required kernel") || strings.Contains(s, "kernel version") {
		return "version_kernel_incompatible"
	}
	if strings.Contains(s, "no such file") || strings.Contains(s, "cannot find") {
		return "objeto_ebpf_ausente"
	}
	return "otro"
}

// fillProcessesListGopsutil rellena processes_list cuando eBPF no está disponible
// o falló la lectura del mapa (misma familia de APIs que Windows/macOS).
func (c *linuxCollector) fillProcessesListGopsutil(cycleCtx context.Context, snap *Snapshot, limit int) {
	if snap == nil {
		return
	}
	if limit <= 0 {
		limit = maxProcessesPerSnapshot
	}
	procs, err := process.ProcessesWithContext(cycleCtx)
	if err != nil || cycleCtx.Err() != nil {
		return
	}
	rows := make([]procLightRow, 0, 256)
	for _, proc := range procs {
		if cycleCtx.Err() != nil {
			break
		}
		procCtx, procCancel := context.WithTimeout(cycleCtx, perProcBudgetLinux)
		name, _ := proc.NameWithContext(procCtx)
		cpuPct, _ := proc.CPUPercentWithContext(procCtx)
		var rssU uint64
		if memInfo, memErr := proc.MemoryInfoWithContext(procCtx); memErr == nil && memInfo != nil {
			rssU = memInfo.RSS
		}
		procCancel()
		rows = append(rows, procLightRow{pid: proc.Pid, name: name, cpuPct: cpuPct, rss: rssU})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].cpuPct != rows[j].cpuPct {
			return rows[i].cpuPct > rows[j].cpuPct
		}
		return rows[i].rss > rows[j].rss
	})
	if len(rows) > limit {
		rows = rows[:limit]
	}

	snap.ProcessesList = enrichTopProcessesFromLightRows(cycleCtx, rows)
}

// pruneStaleNameCache elimina entradas de nameCache cuyo PID ya no existe bajo
// /proc, usando el presupuesto de contexto restante del ciclo (sin crecer sin límite).
func (c *linuxCollector) pruneStaleNameCache(ctx context.Context) {
	for pid := range c.nameCache {
		select {
		case <-ctx.Done():
			return
		default:
		}
		path := filepath.Join("/proc", strconv.FormatInt(int64(pid), 10))
		st, err := os.Stat(path)
		if err != nil {
			if os.IsNotExist(err) {
				delete(c.nameCache, pid)
			}
			continue
		}
		if !st.IsDir() {
			delete(c.nameCache, pid)
		}
	}
}

func (c *linuxCollector) Close() error {
	if c.tracker == nil {
		return nil
	}
	return c.tracker.Close()
}

func (c *linuxCollector) resolveProcessIdentity(ctx context.Context, proc *process.Process) (string, string) {
	if proc == nil {
		return "[unknown]", ""
	}

	var resolved string
	var appName string
	var cmdlineRead bool
	var cmdline string

	if name, err := proc.NameWithContext(ctx); err == nil {
		trimmed := strings.TrimSpace(name)
		if trimmed != "" {
			resolved = trimmed
			c.nameCache[proc.Pid] = trimmed
		}
	}

	if resolved == "" {
		if exe, err := proc.ExeWithContext(ctx); err == nil {
			exe = strings.TrimSpace(exe)
			if exe != "" {
				resolved = filepath.Base(exe)
				c.nameCache[proc.Pid] = resolved
			}
		}
	}

	if resolved == "" {
		if cl, err := proc.CmdlineWithContext(ctx); err == nil {
			cmdlineRead = true
			cmdline = strings.TrimSpace(cl)
			if cmdline != "" {
				parts := strings.Fields(cmdline)
				if len(parts) > 0 {
					resolved = filepath.Base(parts[0])
					c.nameCache[proc.Pid] = resolved
					appName = appNameFromCmdline(resolved, cmdline)
				}
			}
		}
	}

	if resolved == "" {
		if statusName, err := proc.NameWithContext(ctx); err == nil {
			trimmed := strings.TrimSpace(statusName)
			if trimmed != "" {
				resolved = trimmed
				c.nameCache[proc.Pid] = trimmed
			}
		}
	}

	if resolved == "" {
		if cached, ok := c.nameCache[proc.Pid]; ok && strings.TrimSpace(cached) != "" {
			resolved = cached
		}
	}

	if resolved == "" {
		return "[unknown]", ""
	}

	if appName == "" && !cmdlineRead {
		if cl, err := proc.CmdlineWithContext(ctx); err == nil {
			cmdline = strings.TrimSpace(cl)
			if cmdline != "" {
				appName = appNameFromCmdline(resolved, cmdline)
			}
		}
	}

	return resolved, appName
}

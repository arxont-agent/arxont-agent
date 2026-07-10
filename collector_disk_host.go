// collector_disk_host.go — Medición de I/O de disco a nivel host (Bloque E #28).
//
// Problema que cierra
//
//	Antes de este cambio:
//	  - Linux:   suma `disk.IOCountersWithContext()` global del host.   ✅
//	  - Windows: suma I/O por proceso (`proc.IOCounters`).               ❌
//	  - macOS:   suma I/O por proceso (`proc.IOCounters`).               ❌
//
//	La asimetría tenía dos consecuencias:
//	  1. En Windows/macOS el panel del backend mostraba valores de I/O
//	     sistemáticamente inferiores a los reales, porque la suma por
//	     proceso pierde:
//	       - Actividad del kernel (paginación, sistema de archivos).
//	       - Daemons no enumerables por permisos (System Integrity
//	         Protection en macOS, servicios protegidos en Windows).
//	       - Procesos efímeros que arrancan y terminan entre dos ciclos
//	         del agente.
//	       - Actividad previa al primer ciclo (snapshot inicial).
//	  2. La comparación cross-platform del mismo workload era imposible:
//	     un host Linux y un host Windows ejecutando idéntica carga
//	     mostraban métricas de disco distintas, generando ruido en
//	     dashboards multi-OS.
//
// Solución
//
//	Una función helper que llama `disk.IOCountersWithContext()` global
//	después del bucle por proceso (que sigue usándose para alimentar
//	`ProcessTelemetry.ReadBytes/WriteBytes` per-proceso, dato útil para
//	identificar al proceso top-IO). Los campos a nivel snapshot
//	(`DiskReadBytes`/`DiskWriteBytes`) se rellenan SOLO desde la
//	medición global, garantizando paridad bit a bit con Linux.
//
// Robustez
//
//	`disk.IOCountersWithContext` está implementado por `gopsutil/v3`
//	en las tres plataformas:
//	  - Linux: lee `/proc/diskstats`.
//	  - Windows: usa `IOCTL_DISK_PERFORMANCE_DATA` / WMI fallback.
//	  - macOS: usa `IOServiceMatching("IOMedia")` vía IOKit.
//
//	Si la llamada falla (sin permisos, FS read-only en contenedor,
//	contexto cancelado), dejamos los campos en cero — el backend
//	tolera ese caso porque `omitempty` no aplica a uint64 == 0 y el
//	front muestra "—" cuando ambos son cero (semántica documentada
//	en BACKEND.md).
//
// Greenness
//
//	Una sola syscall extra por ciclo (no entra en el path crítico de
//	cada proceso). Cero allocs en hot path porque la iteración del
//	map devuelto por `disk.IOCounters` es transitoria y se libera al
//	final de la función.
package main

import (
	"context"

	"github.com/shirou/gopsutil/v3/disk"
)

// applyHostDiskIO suma los contadores de I/O de TODOS los discos del
// host y los escribe en `snap.DiskReadBytes`/`snap.DiskWriteBytes`.
// Sobreescribe cualquier valor previo (los collectors Windows/macOS YA
// NO acumulan I/O por proceso a estos campos tras Bloque E #28).
//
// Si la lectura falla, deja los campos en cero (best-effort, no rompe
// el ciclo). El contexto del ciclo (`ctx`) acota el tiempo total —
// `disk.IOCountersWithContext` lo respeta.
func applyHostDiskIO(ctx context.Context, snap *Snapshot) {
	if snap == nil || ctx == nil {
		return
	}
	if ctx.Err() != nil {
		return
	}
	io, err := disk.IOCountersWithContext(ctx)
	if err != nil {
		return
	}
	var read, write uint64
	for _, c := range io {
		read += c.ReadBytes
		write += c.WriteBytes
	}
	snap.DiskReadBytes = read
	snap.DiskWriteBytes = write
}

// counterIntervalDelta convierte un contador acumulativo del SO en delta del intervalo.
func counterIntervalDelta(prev, current uint64) uint64 {
	if current >= prev {
		return current - prev
	}
	return current
}

// hostIODeltaState convierte contadores acumulativos de disco y red del SO en deltas
// por intervalo de captura (paridad Linux/Windows/macOS — T49).
type hostIODeltaState struct {
	prevDiskRead, prevDiskWrite uint64
	diskInitialized             bool
	prevNetRx, prevNetTx        uint64
	netInitialized              bool
}

func (s *hostIODeltaState) applyDiskDelta(snap *Snapshot) {
	if snap == nil {
		return
	}
	accumRead, accumWrite := snap.DiskReadBytes, snap.DiskWriteBytes
	if !s.diskInitialized {
		s.prevDiskRead, s.prevDiskWrite = accumRead, accumWrite
		s.diskInitialized = true
		snap.DiskReadBytes, snap.DiskWriteBytes = 0, 0
		return
	}
	snap.DiskReadBytes = counterIntervalDelta(s.prevDiskRead, accumRead)
	snap.DiskWriteBytes = counterIntervalDelta(s.prevDiskWrite, accumWrite)
	s.prevDiskRead, s.prevDiskWrite = accumRead, accumWrite
}

func (s *hostIODeltaState) applyNetworkDelta(snap *Snapshot, accumRx, accumTx uint64) {
	if snap == nil {
		return
	}
	if !s.netInitialized {
		s.prevNetRx, s.prevNetTx = accumRx, accumTx
		s.netInitialized = true
		snap.NetworkRxBytes, snap.NetworkTxBytes = 0, 0
		return
	}
	snap.NetworkRxBytes = counterIntervalDelta(s.prevNetRx, accumRx)
	snap.NetworkTxBytes = counterIntervalDelta(s.prevNetTx, accumTx)
	s.prevNetRx, s.prevNetTx = accumRx, accumTx
}

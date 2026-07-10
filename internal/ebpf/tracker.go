// tracker.go
//
// Carga y administra los programas eBPF de atribución por proceso generados por
// bpf2go: tracepoint sched_switch para acumular tiempo y sched_process_exit para
// purgar mapas por PID, exponiendo snapshots del mapa de tiempo de CPU.
// Dependencias clave: github.com/cilium/ebpf, objetos cpu_tracker_bpf*.o/.go.
package ebpf

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

const (
	// DefaultTrackerObjectPath es la salida esperada del pipeline bpf2go.
	DefaultTrackerObjectPath = "internal/ebpf/cpu_tracker_bpfel.o"
)

// CPUTracker carga el programa eBPF y permite leer tiempo de CPU acumulado por PID.
type CPUTracker struct {
	coll            *ebpf.Collection
	switchLink      link.Link
	processExitLink link.Link
	cpuTimeNS       *ebpf.Map
}

// NewCPUTracker adjunta sched_switch y sched_process_exit y prepara lectura del mapa.
//
// Tracepoints se usan por estabilidad ABI y menor riesgo de overhead respecto a
// hooks menos estables. La visibilidad por PID habilita atribución energética
// precisa para cálculo de CRS; la salida de proceso evita crecimiento ilimitado
// de las tablas hash en kernel.
func NewCPUTracker(objectPath string) (*CPUTracker, error) {
	if objectPath == "" {
		objectPath = DefaultTrackerObjectPath
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("ajuste memlock falló: %w", err)
	}

	spec, err := ebpf.LoadCollectionSpec(objectPath)
	if err != nil {
		return nil, fmt.Errorf("cargar spec eBPF falló (%s): %w", objectPath, err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("crear colección eBPF falló: %w", err)
	}

	prog, ok := coll.Programs["track_sched_switch"]
	if !ok {
		coll.Close()
		return nil, fmt.Errorf("programa track_sched_switch no encontrado en %s", objectPath)
	}

	cpuMap, ok := coll.Maps["cpu_time_ns"]
	if !ok {
		coll.Close()
		return nil, fmt.Errorf("mapa cpu_time_ns no encontrado en %s", objectPath)
	}

	switchLink, err := link.Tracepoint("sched", "sched_switch", prog, nil)
	if err != nil {
		coll.Close()
		return nil, fmt.Errorf("attach tracepoint sched_switch falló: %w", err)
	}

	progExit, ok := coll.Programs["track_sched_process_exit"]
	if !ok {
		_ = switchLink.Close()
		coll.Close()
		return nil, fmt.Errorf("programa track_sched_process_exit no encontrado en %s", objectPath)
	}
	exitLink, err := link.Tracepoint("sched", "sched_process_exit", progExit, nil)
	if err != nil {
		_ = switchLink.Close()
		coll.Close()
		return nil, fmt.Errorf("attach tracepoint sched_process_exit falló: %w", err)
	}

	return &CPUTracker{
		coll:            coll,
		switchLink:      switchLink,
		processExitLink: exitLink,
		cpuTimeNS:       cpuMap,
	}, nil
}

// SnapshotCPUTime devuelve acumulados de CPU en nanosegundos por PID.
func (t *CPUTracker) SnapshotCPUTime() (map[uint32]uint64, error) {
	out := make(map[uint32]uint64)

	var pid uint32
	var total uint64
	iter := t.cpuTimeNS.Iterate()
	for iter.Next(&pid, &total) {
		out[pid] = total
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("iteración de mapa eBPF falló: %w", err)
	}

	return out, nil
}

// Close libera recursos de hook y colección eBPF.
func (t *CPUTracker) Close() error {
	var closeErr error
	if t.processExitLink != nil {
		if err := t.processExitLink.Close(); err != nil {
			closeErr = err
		}
	}
	if t.switchLink != nil {
		if err := t.switchLink.Close(); err != nil {
			closeErr = err
		}
	}
	if t.coll != nil {
		t.coll.Close()
	}
	return closeErr
}

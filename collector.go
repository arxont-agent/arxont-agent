// collector.go
//
// Contrato unificado de recolección de métricas para múltiples plataformas.
//
// El Snapshot incluye telemetría energética opcional (omitempty): en Linux el
// colector enlaza el paquete internal/energy (RAPL package/dram vía powercap o
// TDP estático desde cpuinfo); en Windows y macOS la fuente queda "unavailable"
// hasta integrar WMI u otro bridge.
//
// disk_read_bytes, disk_write_bytes, network_rx_bytes y network_tx_bytes son deltas
// del intervalo de captura (no acumulados desde boot). El primer ciclo tras arranque
// reporta 0 en disco y red en todas las plataformas.
package main

import "time"

// maxProcessesPerSnapshot acota processes_list en todas las plataformas (eBPF o gopsutil).
const maxProcessesPerSnapshot = 20

type ProcessTelemetry struct {
	PID                int32   `json:"pid"`
	Name               string  `json:"name"`
	AppName            string  `json:"app_name,omitempty"`
	CPUUsagePercent    float64 `json:"cpu_usage_percent"`
	CPUUsageCycles     uint64  `json:"cpu_usage_cycles"`
	RSSBytes           uint64  `json:"rss_bytes"`
	VirtualMemoryBytes uint64  `json:"virtual_memory_bytes"`
	ReadBytes          uint64  `json:"read_bytes"`
	WriteBytes         uint64  `json:"write_bytes"`
	NumThreads         int32   `json:"num_threads"`
	TCPConnections     int32   `json:"tcp_connections"`
}

type Snapshot struct {
	UUID            string    `json:"uuid"`
	Status          string    `json:"status,omitempty"`
	CapturedAt      time.Time `json:"captured_at"`
	HardwareID      string    `json:"hardware_id,omitempty"`
	ServerID        string    `json:"server_id"`
	OS              string    `json:"os"`
	Architecture    string    `json:"architecture"`
	CPUModel        string    `json:"cpu_model"`
	HardwareVendor  string    `json:"hardware_vendor"`
	CloudProvider   string    `json:"cloud_provider,omitempty"`
	CloudRegion     string    `json:"cloud_region,omitempty"`
	InstanceType    string    `json:"instance_type,omitempty"`
	DetectedVirtualization string `json:"detected_virtualization,omitempty"`
	CPUUsagePercent float64   `json:"cpu_usage_percent"`
	CPUCoresCount   int       `json:"cpu_cores_count"`
	RAMUsedBytes    uint64    `json:"ram_used_bytes"`
	RAMTotalBytes   uint64    `json:"ram_total_bytes"`
	DiskReadBytes      uint64 `json:"disk_read_bytes"`
	DiskWriteBytes     uint64 `json:"disk_write_bytes"`
	DiskRootTotalBytes uint64 `json:"disk_root_total_bytes"`
	DiskRootUsedBytes  uint64 `json:"disk_root_used_bytes"`
	DiskVarTotalBytes  uint64 `json:"disk_var_total_bytes"`
	DiskVarUsedBytes   uint64 `json:"disk_var_used_bytes"`
	NetworkRxBytes  uint64    `json:"network_rx_bytes"`
	NetworkTxBytes  uint64    `json:"network_tx_bytes"`
	// PowerWatts y EnergyJoules alimentan cumplimiento ISO 14064 cuando la fuente es RAPL.
	PowerWatts       float64 `json:"power_watts,omitempty"`
	EnergyJoules     float64 `json:"energy_joules,omitempty"`
	EnergySourceType string  `json:"energy_source_type,omitempty"`
	// Valores posibles incluyen: "rapl" | "rapl_error" | "tdp_static" | "estimated_windows" |
	// "estimated_macos" | "unavailable" (el backend puede normalizar o degradar tras ingest).
	// "rapl" = medición RAPL coherente (potencia > 0)
	// "rapl_error" = contador RAPL presente pero lectura no usable (no alimenta TDP dinámico)
	// "tdp_static" = estimación desde TDP modelo CPU (Ley 1931)
	// "unavailable" = sin dato energético fiable
	// DRAMPowerWatts y DRAMEnergyJoules provienen del dominio RAPL dram (Linux, Xeon+).
	// DRAMEnergySourceType: "rapl_dram" | "unavailable"
	DRAMPowerWatts       float64 `json:"dram_power_watts,omitempty"`
	DRAMEnergyJoules     float64 `json:"dram_energy_joules,omitempty"`
	DRAMEnergySourceType string  `json:"dram_energy_source_type,omitempty"`
	CaptureIntervalSeconds int    `json:"capture_interval_seconds,omitempty"`
	AgentVersion           string `json:"agent_version,omitempty"`
	// AgentSHA256 huella del ejecutable en ejecución (autoupdate y panel de flota).
	AgentSHA256            string `json:"agent_sha256,omitempty"`
	// EbpfAvailable sin omitempty: el backend debe distinguir explícitamente false.
	EbpfAvailable bool               `json:"ebpf_available"`
	ProcessesList []ProcessTelemetry `json:"processes_list"`
	// OverflowEntriesLost informa al backend snapshots perdidos tras ENOSPC en buffer local.
	OverflowEntriesLost int `json:"overflow_entries_lost,omitempty"`
}

type Collector interface {
	Collect() (Snapshot, error)
	Close() error
}

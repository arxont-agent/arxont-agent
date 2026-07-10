package main

import "fmt"

const (
	maxServerIDLen   = 256
	maxCPUModelLen   = 256
	maxHardwareIDLen = 128
	minHardwareIDLen = 8
	maxOSLen         = 256
	maxArchLen       = 64
)

// validateCollectedPayload aplica los mismos límites que el backend antes de
// encolar/enviar snapshots, evitando reintentos por payloads rechazados.
func validateCollectedPayload(p *Snapshot) error {
	if p == nil {
		return fmt.Errorf("snapshot nil")
	}
	if len(p.ServerID) > maxServerIDLen {
		return fmt.Errorf("server_id excede %d chars", maxServerIDLen)
	}
	hw := len(p.HardwareID)
	if hw > 0 && (hw < minHardwareIDLen || hw > maxHardwareIDLen) {
		return fmt.Errorf("hardware_id debe tener %d-%d chars", minHardwareIDLen, maxHardwareIDLen)
	}
	if len(p.OS) > maxOSLen {
		return fmt.Errorf("os excede %d chars", maxOSLen)
	}
	if len(p.Architecture) > maxArchLen {
		return fmt.Errorf("architecture excede %d chars", maxArchLen)
	}
	if len(p.CPUModel) > maxCPUModelLen {
		p.CPUModel = p.CPUModel[:maxCPUModelLen]
	}
	return nil
}

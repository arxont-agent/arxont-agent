//go:build linux

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
)

const machineIDPathLinux = "/etc/machine-id"

// platformStableHardwareID usa /etc/machine-id (systemd), estable entre reinicios
// y reinstalaciones del agente en el mismo SO. Formato MID-<hex> por privacidad.
func platformStableHardwareID() string {
	b, err := os.ReadFile(machineIDPathLinux)
	if err != nil {
		return ""
	}
	mid := strings.TrimSpace(string(b))
	if mid == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(mid))
	return fmt.Sprintf("MID-%x", sum[:8])
}

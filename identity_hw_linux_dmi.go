//go:build linux

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
)

const dmiProductUUIDPath = "/sys/class/dmi/id/product_uuid"

// linuxDMIHardwareID usa product_uuid del SMBIOS cuando está disponible (Hetzner, bare metal).
// Prioridad inferior a metadata cloud y superior a /etc/machine-id (clones comparten machine-id).
func linuxDMIHardwareID() string {
	b, err := os.ReadFile(dmiProductUUIDPath)
	if err != nil {
		return ""
	}
	raw := strings.TrimSpace(string(b))
	if raw == "" || strings.EqualFold(raw, "00000000-0000-0000-0000-000000000000") {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.ToLower(raw)))
	return fmt.Sprintf("DMI-%x", sum[:8])
}

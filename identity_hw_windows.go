//go:build windows

package main

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// platformStableHardwareID deriva un ID estable del MachineGuid de Windows
// (HKLM\SOFTWARE\Microsoft\Cryptography), constante por instalación de SO y
// distinto entre clones solo si el SID/MachineGuid diverge (sysprep regenera Guid).
func platformStableHardwareID() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.READ)
	if err != nil {
		return ""
	}
	defer k.Close()
	guid, _, err := k.GetStringValue("MachineGuid")
	if err != nil {
		return ""
	}
	guid = strings.TrimSpace(guid)
	if guid == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.ToLower(guid)))
	return fmt.Sprintf("MID-%x", sum[:8])
}

//go:build darwin

package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// platformStableHardwareID intenta IOPlatformSerialNumber vía ioreg (equivalente
// a identificadores usados por Apple para garantía). Si falla (sandbox, permisos),
// devuelve cadena vacía y getOrCreateHardwareID usa el archivo persistente.
func platformStableHardwareID() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return ""
	}
	const needle = `"IOPlatformSerialNumber" = "`
	raw := string(out)
	i := strings.Index(raw, needle)
	if i < 0 {
		return ""
	}
	raw = raw[i+len(needle):]
	j := strings.IndexByte(raw, '"')
	if j <= 0 {
		return ""
	}
	serial := strings.TrimSpace(raw[:j])
	if serial == "" || serial == "Not Available" {
		return ""
	}
	sum := sha256.Sum256([]byte(serial))
	return fmt.Sprintf("MID-%x", sum[:8])
}

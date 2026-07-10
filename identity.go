package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/google/uuid"
)

// cloudProviderHardwareIDForTest sustituye cloudProviderHardwareID en tests; nil en producción.
var cloudProviderHardwareIDForTest func(context.Context) string

func callCloudProviderHardwareID(ctx context.Context) string {
	if cloudProviderHardwareIDForTest != nil {
		return cloudProviderHardwareIDForTest(ctx)
	}
	return cloudProviderHardwareID(ctx)
}

func identityStoragePath() string {
	if runtime.GOOS == "linux" {
		return "/var/lib/arxont/hardware_id"
	}
	cfg, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(cfg) == "" {
		return "hardware_id"
	}
	return filepath.Join(cfg, "arxont", "hardware_id")
}

// getOrCreateHardwareID devuelve un identificador estable por máquina.
//
// Fuentes por plataforma (prioridad):
//   - Linux/macOS/Windows cloud: instance ID GCP / AWS / Azure (metadata, timeout 1s/proveedor).
//   - Linux bare metal / VPS sin metadata: hash de /sys/class/dmi/id/product_uuid (DMI-*).
//   - Linux: hash SHA-256 truncado de /etc/machine-id (estable en la instalación).
//   - Windows: hash de MachineGuid (HKLM\SOFTWARE\Microsoft\Cryptography).
//   - macOS: hash de IOPlatformSerialNumber (ioreg) cuando está disponible.
//   - Fallback: UUID persistido bajo identityStoragePath() (supervivencia si no
//     hay fuente de hardware; puede cambiar si se borra el archivo).
func getOrCreateHardwareID() (string, error) {
	id, source, err := resolveHardwareID()
	if err != nil {
		return "", err
	}
	logInfo("hardware_id_resolved", "hardware_id establecido", map[string]any{
		"event":       "hardware_id_resolved",
		"source":      source,
		"hardware_id": id,
	})
	return id, nil
}

func resolveHardwareID() (id string, source string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if id := callCloudProviderHardwareID(ctx); id != "" {
		source = hardwareIDSourceFromPrefix(id)
		if source == "" {
			source = "cloud_metadata"
		}
		return id, source, nil
	}
	if id := linuxDMIHardwareID(); id != "" {
		return id, "dmi_uuid", nil
	}
	if id := platformStableHardwareID(); id != "" {
		return id, "machine_id", nil
	}
	path := identityStoragePath()
	if b, readErr := os.ReadFile(path); readErr == nil {
		id = strings.TrimSpace(string(b))
		if id != "" {
			return id, "persisted", nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return "", "", err
	}
	id = "ARX-HW-" + strings.ToUpper(strings.ReplaceAll(uuid.NewString(), "-", ""))
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(id+"\n"), 0o640); err != nil {
		return "", "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", "", err
	}
	return id, "generated", nil
}

func hardwareIDSourceFromPrefix(id string) string {
	switch {
	case strings.HasPrefix(id, "GCP-"):
		return "gcp_metadata"
	case strings.HasPrefix(id, "AWS-"):
		return "aws_metadata"
	case strings.HasPrefix(id, "AZR-"):
		return "azure_metadata"
	case strings.HasPrefix(id, "DMI-"):
		return "dmi_uuid"
	default:
		return ""
	}
}

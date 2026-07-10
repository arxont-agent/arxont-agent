//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/google/uuid"
	"github.com/kardianos/service"
)

func stopAgentServiceBestEffort() error {
	s, err := newServiceForInstall(nil)
	if err != nil {
		return nil
	}
	_ = service.Control(s, "stop")
	return nil
}

func regenerateOSMachineIdentity() error {
	path := machineIDPathLinux
	if p := strings.TrimSpace(machineIDPathForTest); p != "" {
		path = p
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		return fmt.Errorf("truncate %s: %w", path, err)
	}
	if path != machineIDPathLinux {
		id := strings.ReplaceAll(uuid.NewString(), "-", "")
		return os.WriteFile(path, []byte(id+"\n"), 0o644)
	}
	cmd := exec.Command("systemd-machine-id-setup")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("systemd-machine-id-setup: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func cloneRecoverPlatformHint() string {
	return "En Linux cloud (GCP/AWS/Azure) el agente usará el instance-id del proveedor tras reinstalar."
}

// machineIDPathForTest sustituye /etc/machine-id en tests; vacío en producción.
var machineIDPathForTest string

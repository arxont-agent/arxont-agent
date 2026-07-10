package main

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/shirou/gopsutil/v3/process"
)

// appNameFromCmdline deriva app_name localmente; el cmdline no se persiste ni serializa.
func appNameFromCmdline(processName, cmdline string) string {
	name := strings.TrimSpace(processName)
	if name == "" || name == "[unknown]" {
		return ""
	}
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(name), ".exe"))
	return resolveAppName(base, cmdline)
}

// fillAppNameFromProcess lee cmdline una vez; si falla, AppName queda vacío sin error ni log.
func fillAppNameFromProcess(ctx context.Context, proc *process.Process, pt *ProcessTelemetry) {
	if pt == nil || proc == nil {
		return
	}
	cmdline, err := proc.CmdlineWithContext(ctx)
	if err != nil {
		return
	}
	if app := appNameFromCmdline(pt.Name, cmdline); app != "" {
		pt.AppName = app
	}
}

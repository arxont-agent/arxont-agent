//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const arxontSystemdUnitPath = "/etc/systemd/system/arxont-agent.service"

// patchPlatformService es el punto de entrada cross-platform invocado
// desde `service_agent.go::installArxontService` tras `s.Install()`.
// En Linux delega en `patchSystemdUnit` (implementación específica de
// systemd que `kardianos/service` no cubre).
func patchPlatformService() error { return patchSystemdUnit() }

func patchSystemdUnit() error {
	data, err := os.ReadFile(arxontSystemdUnitPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", arxontSystemdUnitPath, err)
	}

	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	out, meta := transformSystemdUnitLines(lines)
	out = insertMissingSystemdUnitLines(out, meta)

	trimmed := strings.TrimRight(string(data), "\n\r")
	newContent := strings.Join(out, "\n")
	if len(trimmed) > 0 {
		newContent += "\n"
	}

	if err := os.WriteFile(arxontSystemdUnitPath, []byte(newContent), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", arxontSystemdUnitPath, err)
	}
	if err := exec.Command("systemctl", "daemon-reload").Run(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w", err)
	}

	logInfo("service_install", "unidad systemd parcheada (Type=notify, WatchdogSec=30, límites de arranque)", nil)
	return nil
}

const arxontManagedEnvFileUnitPath = "/etc/arxont/env"

type systemdUnitPatchMeta struct {
	hasType                  bool
	hasWatchdog              bool
	hasRestart               bool
	hasRestartSec            bool
	hasStartLimitIntervalSec bool
	hasStartLimitBurst       bool
	hasEnvironmentFile       bool
	serviceSectionEnd        int
	typeLine                 int
	restartLine              int
	restartSecLine           int
	startLimitIntervalSec    int
}

func transformSystemdUnitLines(lines []string) ([]string, systemdUnitPatchMeta) {
	var out []string
	meta := systemdUnitPatchMeta{
		typeLine:              -1,
		restartLine:           -1,
		restartSecLine:        -1,
		startLimitIntervalSec: -1,
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		switch {
		case trimmed == "[Service]":
			out = append(out, line)
			meta.serviceSectionEnd = len(out) - 1
		case strings.HasPrefix(trimmed, "Type="):
			meta.hasType = true
			out = append(out, "Type=notify")
			meta.typeLine = len(out) - 1
		case strings.HasPrefix(trimmed, "WatchdogSec="):
			meta.hasWatchdog = true
			out = append(out, "WatchdogSec=30")
		case strings.HasPrefix(trimmed, "Restart="):
			meta.hasRestart = true
			out = append(out, "Restart=on-failure")
			meta.restartLine = len(out) - 1
		case strings.HasPrefix(trimmed, "RestartSec="):
			meta.hasRestartSec = true
			out = append(out, "RestartSec=5")
			meta.restartSecLine = len(out) - 1
		case strings.HasPrefix(trimmed, "StartLimitInterval=") && !strings.HasPrefix(trimmed, "StartLimitIntervalSec="):
			// kardianos emite StartLimitInterval= (legado); se sustituye por StartLimitIntervalSec=60.
			continue
		case strings.HasPrefix(trimmed, "StartLimitIntervalSec="):
			meta.hasStartLimitIntervalSec = true
			out = append(out, "StartLimitIntervalSec=60")
			meta.startLimitIntervalSec = len(out) - 1
		case strings.HasPrefix(trimmed, "StartLimitBurst="):
			meta.hasStartLimitBurst = true
			out = append(out, "StartLimitBurst=3")
		case strings.HasPrefix(trimmed, "EnvironmentFile="):
			meta.hasEnvironmentFile = true
			out = append(out, "EnvironmentFile="+arxontManagedEnvFileUnitPath)
		case strings.HasPrefix(trimmed, "Environment=") && strings.Contains(trimmed, "ARXONT_TOKEN"):
			// No incluir secretos en la unidad (visibles en systemctl show).
			continue
		default:
			out = append(out, line)
		}
	}

	return out, meta
}

func insertMissingSystemdUnitLines(out []string, meta systemdUnitPatchMeta) []string {
	if !meta.hasEnvironmentFile && meta.serviceSectionEnd >= 0 {
		out = insertLinesAfter(out, meta.serviceSectionEnd, "EnvironmentFile="+arxontManagedEnvFileUnitPath)
		meta.hasEnvironmentFile = true
		shiftIndices(&meta, meta.serviceSectionEnd+1, 1)
	}

	if !meta.hasType && meta.serviceSectionEnd >= 0 {
		out = insertLinesAfter(out, meta.serviceSectionEnd, "Type=notify")
		meta.typeLine = meta.serviceSectionEnd + 1
		meta.hasType = true
		shiftIndices(&meta, meta.serviceSectionEnd+1, 1)
	}

	if !meta.hasWatchdog {
		insertAfter := meta.typeLine
		if insertAfter < 0 && meta.serviceSectionEnd >= 0 {
			insertAfter = meta.serviceSectionEnd
		}
		if insertAfter >= 0 {
			out = insertLinesAfter(out, insertAfter, "WatchdogSec=30")
			shiftIndices(&meta, insertAfter+1, 1)
			meta.hasWatchdog = true
		}
	}

	if !meta.hasRestart {
		insertAfter := meta.serviceSectionEnd
		if meta.typeLine >= 0 {
			insertAfter = meta.typeLine
		}
		if insertAfter >= 0 {
			out = insertLinesAfter(out, insertAfter, "Restart=on-failure")
			meta.restartLine = insertAfter + 1
			meta.hasRestart = true
			shiftIndices(&meta, insertAfter+1, 1)
		}
	}

	if !meta.hasRestartSec {
		insertAfter := meta.restartLine
		if insertAfter < 0 {
			insertAfter = meta.serviceSectionEnd
		}
		if insertAfter >= 0 {
			out = insertLinesAfter(out, insertAfter, "RestartSec=5")
			meta.restartSecLine = insertAfter + 1
			meta.hasRestartSec = true
			shiftIndices(&meta, insertAfter+1, 1)
		}
	}

	if !meta.hasStartLimitIntervalSec && meta.restartSecLine >= 0 {
		out = insertLinesAfter(out, meta.restartSecLine, "StartLimitIntervalSec=60")
		meta.startLimitIntervalSec = meta.restartSecLine + 1
		meta.hasStartLimitIntervalSec = true
		shiftIndices(&meta, meta.restartSecLine+1, 1)
	}

	if !meta.hasStartLimitBurst {
		insertAfter := meta.startLimitIntervalSec
		if insertAfter < 0 && meta.restartSecLine >= 0 {
			insertAfter = meta.restartSecLine
		}
		if insertAfter >= 0 {
			out = insertLinesAfter(out, insertAfter, "StartLimitBurst=3")
		}
	}

	return out
}

func insertLinesAfter(out []string, idx int, lines ...string) []string {
	if idx < 0 || idx >= len(out) {
		return append(out, lines...)
	}
	at := idx + 1
	result := make([]string, 0, len(out)+len(lines))
	result = append(result, out[:at]...)
	result = append(result, lines...)
	result = append(result, out[at:]...)
	return result
}

func shiftIndices(meta *systemdUnitPatchMeta, from, delta int) {
	if meta.typeLine >= from {
		meta.typeLine += delta
	}
	if meta.restartLine >= from {
		meta.restartLine += delta
	}
	if meta.restartSecLine >= from {
		meta.restartSecLine += delta
	}
	if meta.startLimitIntervalSec >= from {
		meta.startLimitIntervalSec += delta
	}
	if meta.serviceSectionEnd >= from {
		meta.serviceSectionEnd += delta
	}
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2024 ARXONT

package main

import (
	"log/slog"
	"os"
	"strings"
)

const (
	agentModeAuditoria  = "auditoria"
	agentModeTelemetria = "telemetria"
)

// resolveAgentMode devuelve auditoria o telemetria (default: auditoria).
// Prioridad: flag --mode, luego ARXONT_MODE.
func resolveAgentMode(flagMode string) string {
	raw := strings.ToLower(strings.TrimSpace(flagMode))
	if raw == "" {
		raw = strings.ToLower(strings.TrimSpace(os.Getenv("ARXONT_MODE")))
	}
	switch raw {
	case "", agentModeAuditoria:
		return agentModeAuditoria
	case agentModeTelemetria:
		return agentModeTelemetria
	default:
		logWarn("config", "ARXONT_MODE/--mode inválido; usando auditoria", map[string]any{"value": raw})
		return agentModeAuditoria
	}
}

func logAgentModeStartup(mode string) {
	switch mode {
	case agentModeTelemetria:
		slog.Info("[ARXONT] Modo: telemetria (>95% precisión) — con permisos root")
	default:
		slog.Info("[ARXONT] Modo: auditoria (~70% precisión) — sin permisos root")
	}
}

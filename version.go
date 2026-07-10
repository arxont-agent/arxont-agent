package main

import (
	"errors"
	"strings"
)

// AgentVersion es la versión del binario inyectada en release con:
//
//	go build -ldflags="-X main.AgentVersion=1.2.3"
//
// Si no se inyecta, permanece "dev" para distinguir builds locales.
var AgentVersion = "dev"

// agentVersionServiceModeError rechaza AgentVersion=dev fuera de consola interactiva.
// En servicio systemd un binario dev omitiría verificación Ed25519 en autoupdate.
func agentVersionServiceModeError(interactive bool) error {
	if interactive {
		return nil
	}
	if strings.TrimSpace(AgentVersion) == "dev" {
		return errors.New("AgentVersion=dev no permitido en modo servicio; compile con build.sh (ldflags de release)")
	}
	return nil
}

// validateAgentVersionForServiceMode aborta el arranque si el binario es dev en daemon.
func validateAgentVersionForServiceMode(interactive bool) {
	if err := agentVersionServiceModeError(interactive); err != nil {
		logFatal("config", err.Error(), map[string]any{"agent_version": AgentVersion})
	}
}

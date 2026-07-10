// clone_recover.go — Recuperación local tras conflicto identity_clone_conflict (clon de disco).
//
// Ejecutar en la máquina COPIA (no en el original). Regenera identidad del SO,
// elimina registration.json y el hardware_id persistido del agente para forzar
// un nuevo registro con enlace de instalación.
package main

import (
	"fmt"
	"os"
	"strings"
)

type cloneRecoverResult struct {
	Steps []string `json:"steps"`
	Error string   `json:"error,omitempty"`
}

// runCloneRecoverCLI ejecuta la recuperación o imprime el plan en dry-run. Códigos: 0 OK, 1 error.
func runCloneRecoverCLI(dryRun bool) int {
	res := performCloneRecover(dryRun)
	for _, step := range res.Steps {
		fmt.Println(step)
	}
	if res.Error != "" {
		fmt.Fprintf(os.Stderr, "[ARXONT] clone-recover: %s\n", res.Error)
		return 1
	}
	if dryRun {
		fmt.Println("[ARXONT] Modo simulación (--clone-recover-dry-run): no se aplicaron cambios.")
	} else {
		fmt.Println("[ARXONT] Recuperación completada. Obtenga un enlace nuevo en Configuración y ejecute --install-verify.")
	}
	return 0
}

func performCloneRecover(dryRun bool) cloneRecoverResult {
	var steps []string
	appendStep := func(msg string) {
		steps = append(steps, msg)
	}

	appendStep("[1/4] Deteniendo servicio arxont-agent (si está activo)...")
	if !dryRun {
		if err := stopAgentServiceBestEffort(); err != nil {
			return cloneRecoverResult{Steps: steps, Error: err.Error()}
		}
	}

	appendStep("[2/4] Regenerando identidad de máquina del SO...")
	if !dryRun {
		if err := regenerateOSMachineIdentity(); err != nil {
			return cloneRecoverResult{Steps: steps, Error: err.Error()}
		}
	}

	regPath := agentRegistrationStatePath()
	appendStep("[3/4] Eliminando registro local: " + regPath)
	if !dryRun {
		if err := clearAgentRegistrationState(); err != nil {
			return cloneRecoverResult{Steps: steps, Error: "no se pudo borrar registration.json: " + err.Error()}
		}
	}

	hwPath := identityStoragePath()
	appendStep("[4/4] Eliminando hardware_id persistido: " + hwPath)
	if !dryRun {
		if err := os.Remove(hwPath); err != nil && !os.IsNotExist(err) {
			return cloneRecoverResult{Steps: steps, Error: "no se pudo borrar hardware_id: " + err.Error()}
		}
	}

	if hint := cloneRecoverPlatformHint(); strings.TrimSpace(hint) != "" {
		appendStep("Nota: " + hint)
	}
	return cloneRecoverResult{Steps: steps}
}

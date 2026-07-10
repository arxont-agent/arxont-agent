// decommission.go — standby remoto cuando el host está archivado en ARXONT.
package main

import (
	"errors"
	"strings"
	"time"
)

const (
	agentPolicyDecommission      = "decommission"
	agentDecommissionRetryDefault = 24 * time.Hour
	agentDecommissionRetryMin     = 1 * time.Hour
	agentDecommissionRetryMax     = 48 * time.Hour
)

// errRegisterDecommissioned indica que el backend archivó el host y el agente
// debe entrar en standby sin reintentar register en ráfaga.
var errRegisterDecommissioned = errors.New("host_decommissioned")

// isAgentDecommissionPolicy comprueba la política remota en respuestas JSON.
func isAgentDecommissionPolicy(policy string) bool {
	return strings.EqualFold(strings.TrimSpace(policy), agentPolicyDecommission)
}

// applyRemoteDecommission persiste standby y devuelve el intervalo hasta el
// próximo ciclo de comprobación.
func applyRemoteDecommission(hardwareID string, hostID int64, retryAfterSec int) time.Duration {
	wait := decommissionRetryDuration(retryAfterSec)
	if err := saveAgentDecommissionState(hardwareID, hostID, int(wait.Seconds())); err != nil {
		logWarn("decommission_state", "no se pudo persistir standby remoto", map[string]any{
			"hardware_id": hardwareID, "error": err.Error(),
		})
	}
	logInfo("decommission_standby", "host archivado en ARXONT; agente en standby remoto", map[string]any{
		"hardware_id": hardwareID,
		"host_id":     hostID,
		"retry_after": wait.String(),
	})
	return wait
}

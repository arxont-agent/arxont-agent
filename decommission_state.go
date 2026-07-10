// decommission_state.go — persistencia local de standby tras archivar host en panel.
package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const agentDecommissionStateFile = "decommission.json"

type agentDecommissionState struct {
	HardwareID   string    `json:"hardware_id"`
	HostID       int64     `json:"host_id,omitempty"`
	Policy       string    `json:"agent_policy"`
	RetryAfter   int       `json:"retry_after_sec,omitempty"`
	Decommission time.Time `json:"decommission_at"`
}

func agentDecommissionStatePath() string {
	envPath := arxontManagedEnvFilePath()
	if strings.TrimSpace(envPath) == "" {
		return agentDecommissionStateFile
	}
	return filepath.Join(filepath.Dir(envPath), agentDecommissionStateFile)
}

func loadAgentDecommissionState(hardwareID string) (agentDecommissionState, bool) {
	hardwareID = strings.TrimSpace(hardwareID)
	if hardwareID == "" {
		return agentDecommissionState{}, false
	}
	raw, err := os.ReadFile(agentDecommissionStatePath())
	if err != nil {
		return agentDecommissionState{}, false
	}
	var st agentDecommissionState
	if err := json.Unmarshal(raw, &st); err != nil {
		return agentDecommissionState{}, false
	}
	if strings.TrimSpace(st.HardwareID) != hardwareID {
		return agentDecommissionState{}, false
	}
	if strings.TrimSpace(st.Policy) != agentPolicyDecommission {
		return agentDecommissionState{}, false
	}
	return st, true
}

func saveAgentDecommissionState(hardwareID string, hostID int64, retryAfterSec int) error {
	hardwareID = strings.TrimSpace(hardwareID)
	if hardwareID == "" {
		return errors.New("hardware_id vacío")
	}
	st := agentDecommissionState{
		HardwareID:   hardwareID,
		HostID:       hostID,
		Policy:       agentPolicyDecommission,
		RetryAfter:   retryAfterSec,
		Decommission: time.Now().UTC(),
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	path := agentDecommissionStatePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func clearAgentDecommissionState() error {
	path := agentDecommissionStatePath()
	err := os.Remove(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func decommissionRetryDuration(retryAfterSec int) time.Duration {
	if retryAfterSec <= 0 {
		return agentDecommissionRetryDefault
	}
	d := time.Duration(retryAfterSec) * time.Second
	if d < agentDecommissionRetryMin {
		return agentDecommissionRetryMin
	}
	if d > agentDecommissionRetryMax {
		return agentDecommissionRetryMax
	}
	return d
}

// registration_state.go — Persistencia local del registro de host.
//
// El flag registered en memoria se pierde al reiniciar el proceso; sin estado
// en disco el agente vuelve a llamar /hosts/register en cada ciclo y puede
// agotar el rate limit del backend. Este fichero evita ese martilleo.
package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const agentRegistrationStateFile = "registration.json"

type agentRegistrationState struct {
	HardwareID   string    `json:"hardware_id"`
	HostID       int64     `json:"host_id,omitempty"`
	RegisteredAt time.Time `json:"registered_at"`
}

func agentRegistrationStatePath() string {
	envPath := arxontManagedEnvFilePath()
	if strings.TrimSpace(envPath) == "" {
		return agentRegistrationStateFile
	}
	return filepath.Join(filepath.Dir(envPath), agentRegistrationStateFile)
}

func loadAgentRegistrationState(hardwareID string) (agentRegistrationState, bool) {
	hardwareID = strings.TrimSpace(hardwareID)
	if hardwareID == "" {
		return agentRegistrationState{}, false
	}
	path := agentRegistrationStatePath()
	raw, err := os.ReadFile(path)
	if err != nil {
		return agentRegistrationState{}, false
	}
	var st agentRegistrationState
	if err := json.Unmarshal(raw, &st); err != nil {
		return agentRegistrationState{}, false
	}
	if strings.TrimSpace(st.HardwareID) != hardwareID {
		return agentRegistrationState{}, false
	}
	if st.RegisteredAt.IsZero() {
		return agentRegistrationState{}, false
	}
	return st, true
}

func saveAgentRegistrationState(hardwareID string, hostID int64) error {
	hardwareID = strings.TrimSpace(hardwareID)
	if hardwareID == "" {
		return errors.New("hardware_id vacío")
	}
	st := agentRegistrationState{
		HardwareID:   hardwareID,
		HostID:       hostID,
		RegisteredAt: time.Now().UTC(),
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	path := agentRegistrationStatePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// clearAgentRegistrationState elimina registration.json (p. ej. soporte manual
// o tests). tryReregisterForPrimaryToken ya no borra el fichero antes de register.
func clearAgentRegistrationState() error {
	path := agentRegistrationStatePath()
	err := os.Remove(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

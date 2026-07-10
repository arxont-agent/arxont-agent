//go:build !linux

package main

import "fmt"

func stopAgentServiceBestEffort() error {
	return nil
}

func regenerateOSMachineIdentity() error {
	return fmt.Errorf("clone-recover: regeneración de machine-id solo soportada en Linux; desinstale el agente en esta copia o asigne identidad única manualmente")
}

func cloneRecoverPlatformHint() string {
	return "En Windows/macOS desinstale el agente en la copia clonada y vuelva a instalar con un enlace nuevo."
}

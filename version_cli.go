package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// printAgentVersionCLI imprime versión inyectada y SHA256 del ejecutable (diagnóstico en host).
func printAgentVersionCLI() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return err
	}
	hash, err := sha256HexFile(exe)
	if err != nil {
		return fmt.Errorf("sha256: %w", err)
	}
	fmt.Printf("version=%s\nsha256=%s\npath=%s\n", AgentVersion, hash, exe)
	return nil
}

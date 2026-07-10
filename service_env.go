package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// writeManagedEnvForServiceInstall persiste credenciales en el archivo env
// gestionado de la plataforma (/etc/arxont/env en Linux/macOS;
// %ProgramFiles%\Arxont\.env en Windows) con permisos 0600 para que la
// unidad de servicio no exponga el token en la definición visible del SO.
func writeManagedEnvForServiceInstall(token, ingestURL string) error {
	envPath := arxontManagedEnvFilePath()
	if envPath == "" {
		return fmt.Errorf("ruta de env gestionado no disponible en esta plataforma")
	}
	dir := filepath.Dir(envPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("crear directorio env: %w", err)
	}
	content := fmt.Sprintf(
		"ARXONT_TOKEN=%s\nARXONT_INGEST_URL=%s\nARXONT_ENV_FILE=%s\n",
		token, ingestURL, envPath,
	)
	tmp, err := os.CreateTemp(dir, ".env_tmp_*")
	if err != nil {
		return fmt.Errorf("crear temporal env: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temporal env: %w", err)
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("escribir temporal env: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temporal env: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("cerrar temporal env: %w", err)
	}
	if err := os.Rename(tmpPath, envPath); err != nil {
		return fmt.Errorf("rename env: %w", err)
	}
	if err := os.Chmod(envPath, 0o600); err != nil {
		return fmt.Errorf("chmod env final: %w", err)
	}
	return nil
}

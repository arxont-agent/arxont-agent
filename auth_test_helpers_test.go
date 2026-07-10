package main

import (
	"os"
	"path/filepath"
	"testing"
)

// authTestSkipManagedEnv evita leer /etc/arxont/env en hosts con agente instalado (p. ej. VPS).
// Los tests deben usar fichero vacío vía ARXONT_ENV_FILE, no cadena vacía (que cae al path del SO).
func authTestSkipManagedEnv(t *testing.T) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "isolated.env")
	if err := os.WriteFile(p, []byte("# test isolation\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARXONT_ENV_FILE", p)
	t.Setenv("CREDENTIALS_DIRECTORY", "")
}

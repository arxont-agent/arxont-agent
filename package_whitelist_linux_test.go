//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPackageManagedPaths_DpkgAvailable simula un sistema con dpkg
// instalado redirigiendo el glob hacia un tempdir con manifiestos
// ficticios. El conjunto debe contener las rutas declaradas.
func TestPackageManagedPaths_DpkgAvailable(t *testing.T) {
	oldGlob := dpkgInfoGlobDefault
	oldCmd := rpmCommandDefault
	t.Cleanup(func() {
		dpkgInfoGlobDefault = oldGlob
		rpmCommandDefault = oldCmd
	})

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "fixture.list"), []byte("/usr/sbin/from-dpkg\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dpkgInfoGlobDefault = filepath.Join(dir, "*.list")
	// Forzar rpm "no disponible" usando un nombre que no existe en
	// PATH: exec.LookPath fallará y la rama RPM se saltará sin error.
	rpmCommandDefault = "rpm-binary-that-should-not-exist-arxont-test"

	got := packageManagedPaths(context.Background())
	if _, ok := got["/usr/sbin/from-dpkg"]; !ok {
		t.Fatalf("dpkg path missing: %v", keys(got))
	}
}

// TestPackageManagedPaths_NeitherAvailable verifica el escenario
// "sistema sin gestor de paquetes" (Requisito #4: degradación
// silenciosa). El conjunto resultante debe ser vacío.
func TestPackageManagedPaths_NeitherAvailable(t *testing.T) {
	oldGlob := dpkgInfoGlobDefault
	oldCmd := rpmCommandDefault
	t.Cleanup(func() {
		dpkgInfoGlobDefault = oldGlob
		rpmCommandDefault = oldCmd
	})

	dir := t.TempDir() // existe pero vacío → glob no devuelve nada
	dpkgInfoGlobDefault = filepath.Join(dir, "*.list")
	rpmCommandDefault = "rpm-binary-that-should-not-exist-arxont-test"

	got := packageManagedPaths(context.Background())
	if len(got) != 0 {
		t.Fatalf("expected empty whitelist when neither dpkg nor rpm available, got %d entries: %v",
			len(got), keys(got))
	}
}

// TestPackageManagedPaths_RpmAvailable simula rpm disponible
// fabricando un script ejecutable que imprime una lista canónica de
// ficheros. La salida debe propagarse al whitelist.
func TestPackageManagedPaths_RpmAvailable(t *testing.T) {
	oldGlob := dpkgInfoGlobDefault
	oldCmd := rpmCommandDefault
	oldArgs := rpmQueryArgs
	t.Cleanup(func() {
		dpkgInfoGlobDefault = oldGlob
		rpmCommandDefault = oldCmd
		rpmQueryArgs = oldArgs
	})

	dir := t.TempDir()
	dpkgInfoGlobDefault = filepath.Join(dir, "*.list") // dpkg vacío

	script := filepath.Join(dir, "fake-rpm.sh")
	body := strings.Join([]string{
		"#!/bin/sh",
		"cat <<'EOF'",
		"/usr/bin/from-rpm",
		"/etc/from-rpm.conf",
		"EOF",
	}, "\n") + "\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	rpmCommandDefault = script
	rpmQueryArgs = nil // los argumentos no importan para el script

	got := packageManagedPaths(context.Background())
	for _, p := range []string{"/usr/bin/from-rpm", "/etc/from-rpm.conf"} {
		if _, ok := got[p]; !ok {
			t.Errorf("missing rpm path %q (got %v)", p, keys(got))
		}
	}
}

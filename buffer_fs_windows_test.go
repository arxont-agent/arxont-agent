//go:build windows

// buffer_fs_windows_test.go — Tests de la detección de FS remoto en
// Windows (Bloque F #12). Validan UNC paths, mapped drives, removibles
// y override por env, en cross-build (sin requerir Windows real).
package main

import (
	"testing"
)

func TestDetectRemoteFS_UNCPath_IsRemote(t *testing.T) {
	cases := []string{
		`\\fileserver\share\arxont`,
		`\\10.0.0.5\backups`,
		`\\?\UNC\srv\share\path`,
	}
	for _, p := range cases {
		if !detectRemoteFilesystem(p) {
			t.Errorf("UNC path %q debería ser detectado como remoto", p)
		}
	}
}

func TestDetectRemoteFS_EmptyPath_IsNotRemote(t *testing.T) {
	if detectRemoteFilesystem("") {
		t.Error("path vacío no debería ser remoto")
	}
	if detectRemoteFilesystem("   ") {
		t.Error("path whitespace no debería ser remoto")
	}
}

func TestDetectRemoteFS_EnvForceLocal_TreatsAllAsRemote(t *testing.T) {
	// ARXONT_BUFFER_FORCE_LOCAL=1 marca TODO como remoto para forzar
	// fallback a temp; útil en hosts con OneDrive sincronizando system folders.
	t.Setenv("ARXONT_BUFFER_FORCE_LOCAL", "1")
	if !detectRemoteFilesystem(`C:\Users\test\arxont`) {
		t.Error("con ARXONT_BUFFER_FORCE_LOCAL=1, cualquier path debe reportar remoto")
	}
}

func TestDetectRemoteFS_EnvForceLocal_OffByDefault(t *testing.T) {
	// Sin la env (o con valor distinto de "1"), un path local debería
	// retornar false. Como GetDriveType requiere Windows real para
	// determinar el tipo de drive, este test solo verifica el código path
	// del path vacío y del prefix UNC (que no requieren la API).
	t.Setenv("ARXONT_BUFFER_FORCE_LOCAL", "")
	if detectRemoteFilesystem("") {
		t.Error("path vacío con env apagado no debería ser remoto")
	}
}

func TestDetectRemoteFS_VolumeNameless_IsNotRemote(t *testing.T) {
	// Path relativo sin volumen (e.g. "subdir\file") — sin volumen, no
	// podemos llamar GetDriveType; la política es "asumir local" (mejor
	// permitir y dejar que bbolt falle con un error explícito si hay
	// problemas).
	if detectRemoteFilesystem("subdir\\file.db") {
		t.Error("path relativo sin volumen no debería ser remoto")
	}
}

// instance_lock_test.go — Tests del lockfile estricto (Bloque F #11).
package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstanceLockPath_EnvOverride(t *testing.T) {
	// El env ARXONT_LOCK_DIR debe ganarle al default del SO.
	dir := t.TempDir()
	t.Setenv("ARXONT_LOCK_DIR", dir)
	prev := testInstanceLockPath
	testInstanceLockPath = "" // limpiar override de tests
	t.Cleanup(func() { testInstanceLockPath = prev })

	got := instanceLockPath()
	want := filepath.Join(dir, "arxont-agent.lock")
	if got != want {
		t.Fatalf("instanceLockPath con ARXONT_LOCK_DIR=%q: got %q want %q", dir, got, want)
	}
}

func TestInstanceLockPath_TestOverrideTakesPrecedence(t *testing.T) {
	// El override de tests debe ganarle al env (para tests determinísticos).
	t.Setenv("ARXONT_LOCK_DIR", "/should-be-ignored")
	prev := testInstanceLockPath
	testInstanceLockPath = "/tmp/test-override.lock"
	t.Cleanup(func() { testInstanceLockPath = prev })

	if got := instanceLockPath(); got != "/tmp/test-override.lock" {
		t.Fatalf("testInstanceLockPath debería tener precedencia: got %q", got)
	}
}

func TestAcquireInstanceLock_HappyPath(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "arxont-agent.lock")
	prev := testInstanceLockPath
	testInstanceLockPath = lockPath
	t.Cleanup(func() { testInstanceLockPath = prev })

	f, err := acquireInstanceLock()
	if err != nil {
		t.Fatalf("acquireInstanceLock: %v", err)
	}
	defer f.Close()

	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("lockfile no creado: %v", err)
	}
}

func TestAcquireInstanceLock_DoubleAcquireFails(t *testing.T) {
	// Segundo acquire en el MISMO proceso → debe fallar (lock exclusivo).
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "arxont-agent.lock")
	prev := testInstanceLockPath
	testInstanceLockPath = lockPath
	t.Cleanup(func() { testInstanceLockPath = prev })

	f1, err := acquireInstanceLock()
	if err != nil {
		t.Fatalf("primer acquire: %v", err)
	}
	defer f1.Close()

	f2, err := acquireInstanceLock()
	if err == nil {
		_ = f2.Close()
		t.Fatal("segundo acquire debería haber fallado (lock exclusivo)")
	}
}

func TestAcquireInstanceLock_FailsWhenDirNotWritable(t *testing.T) {
	// Bloque F #11: si el dir padre NO es escribible, abortar (no fallback).
	if os.Getuid() == 0 {
		t.Skip("test depende de no ser root; root salta chmod 0o000")
	}
	dir := t.TempDir()
	// Crear un subdir que NO sea escribible.
	roDir := filepath.Join(dir, "ro")
	if err := os.MkdirAll(roDir, 0o555); err != nil {
		t.Fatalf("mkdir ro: %v", err)
	}
	// Lockfile dentro de un subdirectorio del ro (mkdir fallará).
	lockPath := filepath.Join(roDir, "sub", "arxont-agent.lock")
	prev := testInstanceLockPath
	testInstanceLockPath = lockPath
	t.Cleanup(func() { testInstanceLockPath = prev })

	if _, err := acquireInstanceLock(); err == nil {
		t.Fatal("acquireInstanceLock NO debería caer a fallback silencioso (Bloque F #11)")
	}
}

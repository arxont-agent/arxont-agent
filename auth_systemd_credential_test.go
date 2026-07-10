// auth_systemd_credential_test.go — Tests de la carga de credenciales
// vía systemd LoadCredential= (Bloque F #13).
package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSystemdCredentialName_DefaultIsArxontToken(t *testing.T) {
	t.Setenv("ARXONT_SYSTEMD_CREDENTIAL_NAME", "")
	if got := systemdCredentialName(); got != "arxont_token" {
		t.Fatalf("default name = %q, want arxont_token", got)
	}
}

func TestSystemdCredentialName_RespectsEnvOverride(t *testing.T) {
	t.Setenv("ARXONT_SYSTEMD_CREDENTIAL_NAME", "my-custom-name")
	if got := systemdCredentialName(); got != "my-custom-name" {
		t.Fatalf("env override no respetado: got %q", got)
	}
}

func TestReadSystemdCredential_NoCredentialsDirectoryReturnsEmpty(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	v, err := readSystemdCredential("arxont_token")
	if err != nil {
		t.Fatalf("err no esperado: %v", err)
	}
	if v != "" {
		t.Fatalf("sin CREDENTIALS_DIRECTORY, valor debe ser '' (got %q)", v)
	}
}

func TestReadSystemdCredential_ReturnsValueWhenPresent(t *testing.T) {
	dir := t.TempDir()
	const expected = "supersecret-token-abc"
	if err := os.WriteFile(filepath.Join(dir, "arxont_token"), []byte(expected+"\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	v, err := readSystemdCredential("arxont_token")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	// Debe llegar con TrimSpace aplicado (sin el \n).
	if v != expected {
		t.Fatalf("got %q want %q", v, expected)
	}
}

func TestReadSystemdCredential_MissingFileReturnsEmptyNoError(t *testing.T) {
	// CREDENTIALS_DIRECTORY existe pero el credential específico no fue
	// aprovisionado: comportamiento esperado es ("", nil) para que el
	// caller siga al siguiente fallback sin lanzar startup error.
	dir := t.TempDir()
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	v, err := readSystemdCredential("arxont_token")
	if err != nil {
		t.Fatalf("err inesperado: %v", err)
	}
	if v != "" {
		t.Fatalf("got %q want ''", v)
	}
}

func TestReadSystemdCredential_EmptyNameReturnsEmpty(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", t.TempDir())
	v, err := readSystemdCredential("")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if v != "" {
		t.Fatalf("got %q want ''", v)
	}
}

func TestReadSystemdCredential_EmptyFileReturnsEmptyNoError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "arxont_token"), []byte("   \n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	v, err := readSystemdCredential("arxont_token")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if v != "" {
		t.Fatalf("empty credential file must fall back (got %q)", v)
	}
}

func TestResolveTokenFromSystemdCredential_E2E(t *testing.T) {
	dir := t.TempDir()
	const tok = "from-systemd-cred"
	if err := os.WriteFile(filepath.Join(dir, "arxont_token"), []byte(tok), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	t.Setenv("ARXONT_SYSTEMD_CREDENTIAL_NAME", "")
	v, err := resolveTokenFromSystemdCredential()
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if v != tok {
		t.Fatalf("got %q want %q", v, tok)
	}
}

func TestResolveAPIToken_PrefersSystemdOverEnvVar(t *testing.T) {
	// Si systemd credential está presente, debe ganar sobre ARXONT_TOKEN.
	dir := t.TempDir()
	const credTok = "from-systemd"
	if err := os.WriteFile(filepath.Join(dir, "arxont_token"), []byte(credTok), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	t.Setenv("ARXONT_SYSTEMD_CREDENTIAL_NAME", "")
	t.Setenv("ARXONT_TOKEN", "from-env-var")

	v, err := resolveAPIToken("")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if v != credTok {
		t.Fatalf("priority broken: got %q want %q (systemd cred debería ganar a env var)", v, credTok)
	}
}

func TestResolveAPIToken_FallsBackToEnvVarWhenNoSystemdCred(t *testing.T) {
	authTestSkipManagedEnv(t)
	t.Setenv("ARXONT_TOKEN", "from-env-fallback")
	v, err := resolveAPIToken("")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if v != "from-env-fallback" {
		t.Fatalf("fallback rompe: got %q", v)
	}
}

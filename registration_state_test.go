package main

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSaveAgentRegistrationState(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARXONT_ENV_FILE", filepath.Join(dir, "agent.env"))
	if err := os.WriteFile(filepath.Join(dir, "agent.env"), []byte("ARXONT_TOKEN=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadAgentRegistrationState("HW-1"); ok {
		t.Fatal("expected no state before save")
	}
	if err := saveAgentRegistrationState("HW-1", 42); err != nil {
		t.Fatal(err)
	}
	st, ok := loadAgentRegistrationState("HW-1")
	if !ok || st.HostID != 42 {
		t.Fatalf("state=%+v ok=%v", st, ok)
	}
	if _, ok := loadAgentRegistrationState("HW-OTHER"); ok {
		t.Fatal("hardware_id mismatch must not load state")
	}
}

func TestShouldRetryRegisterHTTPSkips429(t *testing.T) {
	if shouldRetryRegisterHTTP(http.StatusTooManyRequests, nil) {
		t.Fatal("429 must not be retried on host register")
	}
	if !shouldRetryRegisterHTTP(http.StatusServiceUnavailable, nil) {
		t.Fatal("503 should still be retried")
	}
}

func TestClearAgentRegistrationState(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARXONT_ENV_FILE", filepath.Join(dir, "agent.env"))
	if err := os.WriteFile(filepath.Join(dir, "agent.env"), []byte("ARXONT_TOKEN=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveAgentRegistrationState("HW-1", 1); err != nil {
		t.Fatal(err)
	}
	if err := clearAgentRegistrationState(); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadAgentRegistrationState("HW-1"); ok {
		t.Fatal("state should be cleared")
	}
}

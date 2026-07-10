package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestAgentVersionURLFromIngest(t *testing.T) {
	got := agentVersionURLFromIngest("https://arxont.com/api/ingest")
	want := "https://arxont.com/api/v1/agent/version"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestParseAgentReleaseSemver(t *testing.T) {
	tests := []struct {
		in       string
		want     string
		wantOK   bool
	}{
		{"1.2.3", "v1.2.3", true},
		{"v1.0.127", "v1.0.127", true},
		{"", "", false},
		{"7901173", "", false},
		{"1a7a0ec", "", false},
		{"dev", "", false},
	}
	for _, tc := range tests {
		got, ok := parseAgentReleaseSemver(tc.in)
		if ok != tc.wantOK || got != tc.want {
			t.Fatalf("parseAgentReleaseSemver(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestAgentUpdateDecision(t *testing.T) {
	const remoteSHA = "e395bd6afc5c35c4f859601249f993f57cec3f41c76b813b65a94b32b6edc9b2"
	const localOldSHA = "20726fd001dff6ed15c0ab3671bc305227ac91c7fec63bae990c5d878bb55480"

	t.Run("semver greater", func(t *testing.T) {
		need, _ := agentUpdateDecision("1.0.0", "1.0.127", "1.0.0", localOldSHA, remoteSHA, false)
		if !need {
			t.Fatal("expected update when remote semver greater")
		}
	})
	t.Run("bogus local uses sha256", func(t *testing.T) {
		need, _ := agentUpdateDecision("7901173", "1.0.127", "1.0.0", localOldSHA, remoteSHA, false)
		if !need {
			t.Fatal("expected update when local not semver and sha differs")
		}
	})
	t.Run("same semver different sha", func(t *testing.T) {
		need, _ := agentUpdateDecision("1.0.127", "1.0.127", "1.0.0", localOldSHA, remoteSHA, false)
		if !need {
			t.Fatal("expected update when semver equal but sha256 differs")
		}
	})
	t.Run("same semver same sha", func(t *testing.T) {
		need, reason := agentUpdateDecision("1.0.127", "1.0.127", "1.0.0", remoteSHA, remoteSHA, false)
		if need || reason != "semver and sha256 current" {
			t.Fatalf("got need=%v reason=%q", need, reason)
		}
	})
	t.Run("bogus local sha match", func(t *testing.T) {
		need, reason := agentUpdateDecision("7901173", "1.0.127", "1.0.0", remoteSHA, remoteSHA, false)
		if need || reason != "sha256 current (local version not release semver)" {
			t.Fatalf("got need=%v reason=%q", need, reason)
		}
	})
	t.Run("migration local semver higher but sha differs", func(t *testing.T) {
		need, _ := agentUpdateDecision("7901173.0.1", "1.0.30", "1.0.0", localOldSHA, remoteSHA, false)
		if !need {
			t.Fatal("expected update when post-migration local semver > remote but sha256 differs")
		}
	})
	t.Run("force_update sha mismatch", func(t *testing.T) {
		need, reason := agentUpdateDecision("1.0.29", "1.0.29", "1.0.0", localOldSHA, remoteSHA, true)
		if !need || reason != "force_update: sha256 mismatch" {
			t.Fatalf("got need=%v reason=%q", need, reason)
		}
	})
}

func TestApplyAgentUpdateIfNeeded_skipsWhenLocalIsCurrent(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := sha256HexFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	platformKey := runtime.GOOS + "_" + runtime.GOARCH
	info := agentVersionResponse{
		Version: "1.0.0",
		Assets: map[string]agentVersionAsset{
			platformKey: {URL: "https://example.invalid/agent", SHA256: hash},
		},
	}
	if err := applyAgentUpdateIfNeeded(context.Background(), info, "1.0.0"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestApplyAgentUpdateIfNeeded_skipsWhenRemoteBelowMinVersion(t *testing.T) {
	info := agentVersionResponse{
		Version:    "1.1.0",
		MinVersion: "1.2.0",
		Assets: map[string]agentVersionAsset{
			runtime.GOOS + "_" + runtime.GOARCH: {URL: "https://example.invalid/agent", SHA256: strings.Repeat("b", 64)},
		},
	}
	if err := applyAgentUpdateIfNeeded(context.Background(), info, "1.0.0"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyAgentUpdateAssetSignature_devModeWithoutPubkey(t *testing.T) {
	oldVer := AgentVersion
	oldPub := agentUpdatePublicKey
	AgentVersion = "dev"
	agentUpdatePublicKey = agentUpdatePublicKeyPlaceholder
	t.Cleanup(func() {
		AgentVersion = oldVer
		agentUpdatePublicKey = oldPub
	})
	if err := verifyAgentUpdateAssetSignature(strings.Repeat("a", 64), ""); err != nil {
		t.Fatalf("dev build should allow empty signature: %v", err)
	}
}

func TestVerifyAgentUpdateAssetSignature_productionRequiresPubkey(t *testing.T) {
	oldVer := AgentVersion
	oldPub := agentUpdatePublicKey
	AgentVersion = "1.0.0"
	agentUpdatePublicKey = agentUpdatePublicKeyPlaceholder
	t.Cleanup(func() {
		AgentVersion = oldVer
		agentUpdatePublicKey = oldPub
	})
	err := verifyAgentUpdateAssetSignature(strings.Repeat("a", 64), "")
	if err == nil || !strings.Contains(err.Error(), "Ed25519 obligatorio") {
		t.Fatalf("got err=%v", err)
	}
}

func TestVerifyAgentUpdateAssetSignature_requiresSignatureWhenPubkeySet(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	oldVer := AgentVersion
	oldPub := agentUpdatePublicKey
	AgentVersion = "1.0.0"
	agentUpdatePublicKey = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() {
		AgentVersion = oldVer
		agentUpdatePublicKey = oldPub
	})
	sha := strings.Repeat("b", 64)
	if err := verifyAgentUpdateAssetSignature(sha, ""); err == nil {
		t.Fatal("expected error for empty signature")
	}
	sig := ed25519.Sign(priv, []byte(sha))
	if err := verifyAgentUpdateAssetSignature(sha, base64.StdEncoding.EncodeToString(sig)); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
}

func TestVerifyEd25519Signature_roundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := "deadbeef"
	sig := ed25519.Sign(priv, []byte(msg))
	if err := verifyEd25519Signature(
		base64.StdEncoding.EncodeToString(pub),
		msg,
		base64.StdEncoding.EncodeToString(sig),
	); err != nil {
		t.Fatalf("verify failed: %v", err)
	}
}

func TestDownloadRejectsHTTP(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "agent.new")
	err := downloadAndVerify(
		context.Background(),
		"http://example.com/arxont-agent",
		dest,
		strings.Repeat("a", 64),
		"",
	)
	if err == nil {
		t.Fatal("expected error for http:// download URL")
	}
	if !strings.Contains(err.Error(), "https://") {
		t.Fatalf("error=%v want https requirement", err)
	}
	if _, statErr := os.Stat(dest); statErr == nil {
		t.Fatal("dest file should not be created for rejected http URL")
	}
}

func TestDownloadAcceptsHTTPS(t *testing.T) {
	payload := []byte("arxont-agent-binary-fixture")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	prev := autoupdateHTTPClient
	autoupdateHTTPClient = srv.Client()
	t.Cleanup(func() { autoupdateHTTPClient = prev })

	dest := filepath.Join(t.TempDir(), "agent.new")
	if err := downloadAndVerify(context.Background(), srv.URL, dest, hexSum, ""); err != nil {
		t.Fatalf("downloadAndVerify: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("content mismatch")
	}
}

func TestDownloadAndVerify_sha256Match(t *testing.T) {
	payload := []byte("arxont-agent-binary-fixture")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	prev := autoupdateHTTPClient
	autoupdateHTTPClient = srv.Client()
	t.Cleanup(func() { autoupdateHTTPClient = prev })

	dir := t.TempDir()
	dest := filepath.Join(dir, "agent.new")

	if err := downloadAndVerify(context.Background(), srv.URL, dest, hexSum, ""); err != nil {
		t.Fatalf("downloadAndVerify: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("content mismatch")
	}
}

func TestDownloadAndVerify_sha256Mismatch(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("wrong-bytes"))
	}))
	defer srv.Close()

	prev := autoupdateHTTPClient
	autoupdateHTTPClient = srv.Client()
	t.Cleanup(func() { autoupdateHTTPClient = prev })

	dest := filepath.Join(t.TempDir(), "agent.new")
	err := downloadAndVerify(context.Background(), srv.URL, dest, strings.Repeat("0", 64), "")
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch, got %v", err)
	}
}

func TestResolveAutoUpdateInterval_env(t *testing.T) {
	t.Setenv("ARXONT_AGENT_UPDATE_INTERVAL", "1h")
	if got := resolveAutoUpdateInterval(); got != time.Hour {
		t.Fatalf("got %v want 1h", got)
	}
	t.Setenv("ARXONT_AGENT_UPDATE_INTERVAL", "nope")
	if got := resolveAutoUpdateInterval(); got != defaultAutoUpdateInterval {
		t.Fatalf("invalid env should default: got %v", got)
	}
}

func TestAgentVersionResponse_forceUpdateJSON(t *testing.T) {
	raw := `{"version":"1.0.29","min_version":"1.0.0","force_update":true,"assets":{}}`
	var info agentVersionResponse
	if err := json.Unmarshal([]byte(raw), &info); err != nil {
		t.Fatal(err)
	}
	if !info.ForceUpdate || info.Version != "1.0.29" {
		t.Fatalf("got %+v", info)
	}
}

func TestFetchAgentVersionInfo_noContent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	_, ok, err := fetchAgentVersionInfo(context.Background(), srv.URL+"/api/ingest")
	if err != nil {
		t.Fatalf("fetchAgentVersionInfo: %v", err)
	}
	if ok {
		t.Fatal("expected ok=false for 204")
	}
}

// TestSwapAgentBinaryRollback verifica que un fallo a mitad de swap deja el binario original intacto.
func TestSwapAgentBinaryRollback(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "arxont-agent")
	original := []byte("original-binary-content-v1")
	if err := os.WriteFile(current, original, 0o755); err != nil {
		t.Fatal(err)
	}
	newPath := filepath.Join(dir, "arxont-agent.new")
	if err := os.WriteFile(newPath, []byte("new-binary-v2"), 0o755); err != nil {
		t.Fatal(err)
	}

	missingNew := filepath.Join(dir, "missing-subdir", "arxont-agent.new")
	if err := swapAgentBinary(current, missingNew); err == nil {
		t.Fatal("expected swapAgentBinary to fail with missing new binary")
	}
	got, err := os.ReadFile(current)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("original altered after failed swap: got %q want %q", got, original)
	}
}

// TestAutoupdateRollback verifica restauración de .old si no hay .health tras el período de gracia.
func TestAutoupdateRollback(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "arxont-agent")
	backup := current + ".old"
	if err := os.WriteFile(current, []byte("broken-new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backup, []byte("good-old"), 0o755); err != nil {
		t.Fatal(err)
	}
	swapAt := time.Now().UTC().Add(-15 * time.Minute)
	pendingRaw, _ := json.Marshal(map[string]string{
		"swapped_at": swapAt.Format(time.RFC3339Nano),
	})
	if err := os.WriteFile(autoupdateSidecarPath(current, autoupdateSwapPendingFileName), pendingRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	maybeRollbackFailedAutoupdate(current)

	got, err := os.ReadFile(current)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "good-old" {
		t.Fatalf("rollback: got %q want good-old", got)
	}
	if _, err := os.Stat(backup); err == nil {
		t.Fatal("expected .old removed after rollback")
	}
}

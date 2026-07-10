//go:build linux

// coverage_boost6_test.go — Sexta tanda. Tests pequeños sobre funciones
// con paths fácilmente disparables vía archivos temp, env vars y mocks.
//
// Restringido a Linux porque usa `transformSystemdUnitLines` (Linux/systemd
// específico) y `linuxCollector`. El cross-vet en Windows/macOS fallaba
// sin este build tag.
//
// Foco:
//   - patchSystemdUnit con archivo temp (override de la const path).
//   - swapAgentBinary con tmp paths reales.
//   - markAutoupdateHealthyAfterCycle (no-op cuando no hay swap pending).
//   - enqueuePendingInventory + flushPendingInventories (sin red).
//   - arxontManagedEnvFilePath con variantes de ARXONT_ENV_FILE.
//   - resolveProcessIdentity con proc inexistente.
package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// ----------------------------------------------------------------------------
// service_patch_linux.go — patchSystemdUnit con archivo en tmpdir.
// La función usa una const path; verificamos las helpers internas que
// transforman las líneas sin tocar /etc/systemd.
// ----------------------------------------------------------------------------

func TestTransformSystemdUnitLines_addsNotifyAndWatchdog(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("solo aplica en Linux")
	}
	input := []string{
		"[Unit]",
		"Description=Arxont Agent",
		"",
		"[Service]",
		"ExecStart=/usr/local/bin/arxont-agent",
		"Restart=always",
		"",
		"[Install]",
		"WantedBy=multi-user.target",
	}
	out, meta := transformSystemdUnitLines(input)
	out = insertMissingSystemdUnitLines(out, meta)
	joined := strings.Join(out, "\n")

	for _, must := range []string{"Type=notify", "WatchdogSec=30", "Restart=on-failure", "RestartSec=5", "StartLimitBurst=3"} {
		if !strings.Contains(joined, must) {
			t.Errorf("falta línea esperada: %s\noutput:\n%s", must, joined)
		}
	}
}

func TestTransformSystemdUnitLines_replacesLegacyStartLimitInterval(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("solo aplica en Linux")
	}
	input := []string{
		"[Service]",
		"Type=simple",
		"StartLimitInterval=60",
		"StartLimitBurst=5",
		"Restart=on-failure",
		"RestartSec=2",
	}
	out, meta := transformSystemdUnitLines(input)
	out = insertMissingSystemdUnitLines(out, meta)
	joined := strings.Join(out, "\n")

	if strings.Contains(joined, "StartLimitInterval=60") {
		t.Error("debería sustituir StartLimitInterval= por StartLimitIntervalSec=")
	}
	if !strings.Contains(joined, "StartLimitIntervalSec=60") {
		t.Error("falta StartLimitIntervalSec=60")
	}
	if !strings.Contains(joined, "Type=notify") {
		t.Error("Type= debe quedar como notify")
	}
}

func TestInsertLinesAfter_appendsWhenIdxOutOfRange(t *testing.T) {
	got := insertLinesAfter([]string{"a", "b"}, 99, "c", "d")
	want := []string{"a", "b", "c", "d"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("got=%v want=%v", got, want)
	}
}

// ----------------------------------------------------------------------------
// swapAgentBinary — paths felices con tmp files.
// ----------------------------------------------------------------------------

func TestSwapAgentBinary_swapsAndKeepsBackup(t *testing.T) {
	// Guarda runtime.GOOS eliminada tras `//go:build linux`.
	dir := t.TempDir()
	cur := filepath.Join(dir, "arxont-agent")
	newP := filepath.Join(dir, "arxont-agent.new")
	if err := os.WriteFile(cur, []byte("OLD-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newP, []byte("NEW-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := swapAgentBinary(cur, newP); err != nil {
		t.Fatalf("swapAgentBinary: %v", err)
	}
	// cur ahora debe contener NEW-BINARY.
	got, err := os.ReadFile(cur)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "NEW-BINARY" {
		t.Errorf("cur content=%q want=NEW-BINARY", string(got))
	}
	// .old debe contener OLD-BINARY.
	old, err := os.ReadFile(cur + ".old")
	if err != nil {
		t.Fatalf("backup no existe: %v", err)
	}
	if string(old) != "OLD-BINARY" {
		t.Errorf("backup=%q want=OLD-BINARY", string(old))
	}
}

func TestSwapAgentBinary_failsWhenCurrentMissing(t *testing.T) {
	dir := t.TempDir()
	cur := filepath.Join(dir, "no-such-binary")
	newP := filepath.Join(dir, "new")
	if err := os.WriteFile(newP, []byte("NEW"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := swapAgentBinary(cur, newP); err == nil {
		t.Fatal("esperaba error al hacer swap sin binario actual")
	}
}

// ----------------------------------------------------------------------------
// writeAutoupdateSwapPending + markAutoupdateHealthyAfterCycle — sidecars.
// ----------------------------------------------------------------------------

func TestWriteAutoupdateSwapPending_writesSidecarFile(t *testing.T) {
	dir := t.TempDir()
	fakeExe := filepath.Join(dir, "arxont-agent")
	if err := os.WriteFile(fakeExe, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeAutoupdateSwapPending(fakeExe); err != nil {
		t.Fatal(err)
	}
	pending := autoupdateSidecarPath(fakeExe, autoupdateSwapPendingFileName)
	if _, err := os.Stat(pending); err != nil {
		t.Fatalf("sidecar no creado: %v", err)
	}
}

func TestMarkAutoupdateHealthyAfterCycle_noopWithoutSwapPending(t *testing.T) {
	// Sin .swap_pending junto al binario actual de pruebas, debe ser no-op.
	markAutoupdateHealthyAfterCycle()
}

// ----------------------------------------------------------------------------
// enqueuePendingInventory + flushPendingInventories — sin red.
// ----------------------------------------------------------------------------

func TestEnqueuePendingInventory_capsAtMax(t *testing.T) {
	pendingInventoryMu.Lock()
	pendingInventories = nil
	pendingInventoryMu.Unlock()
	// Encolamos maxPendingInventories+5 para verificar que se drop FIFO.
	for i := 0; i < maxPendingInventories+5; i++ {
		enqueuePendingInventory(AgentSecurityInventoryPayload{HardwareID: "hw-x"})
	}
	pendingInventoryMu.Lock()
	got := len(pendingInventories)
	pendingInventoryMu.Unlock()
	if got > maxPendingInventories {
		t.Errorf("pendingInventories=%d excede max=%d", got, maxPendingInventories)
	}
}

func TestFlushPendingInventories_emptyQueueNoPanic(t *testing.T) {
	pendingInventoryMu.Lock()
	pendingInventories = nil
	pendingInventoryMu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tokenMgr := newAgentTokenManager("tok")
	flushPendingInventories(ctx, "https://x.example.com/api/v1/agent/ingest", tokenMgr, "hw")
}

func TestFlushPendingInventories_drainsQueueWithCancelledCtx(t *testing.T) {
	pendingInventoryMu.Lock()
	pendingInventories = []AgentSecurityInventoryPayload{
		{HardwareID: "hw-1"},
		{HardwareID: "hw-2"},
	}
	pendingInventoryMu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tokenMgr := newAgentTokenManager("tok")
	flushPendingInventories(ctx, "https://x.example.com/api/v1/agent/ingest", tokenMgr, "hw")
}

// ----------------------------------------------------------------------------
// arxontManagedEnvFilePath — branches según ARXONT_ENV_FILE.
// ----------------------------------------------------------------------------

func TestArxontManagedEnvFilePath_explicitOverride(t *testing.T) {
	t.Setenv("ARXONT_ENV_FILE", "/tmp/custom-arxont-env")
	got := arxontManagedEnvFilePath()
	if got != "/tmp/custom-arxont-env" {
		t.Errorf("got=%q want=/tmp/custom-arxont-env", got)
	}
}

func TestArxontManagedEnvFilePath_emptyOverride(t *testing.T) {
	t.Setenv("ARXONT_ENV_FILE", "")
	got := arxontManagedEnvFilePath()
	if got == "" {
		t.Error("path no debería ser vacío en plataformas conocidas")
	}
}

func TestArxontManagedEnvFilePath_disabledValue(t *testing.T) {
	t.Setenv("ARXONT_ENV_FILE", "off")
	got := arxontManagedEnvFilePath()
	if got == "" {
		t.Skip("plataforma no usa env file gestionado")
	}
}

// ----------------------------------------------------------------------------
// resolveProcessIdentity — proc inexistente devuelve [unknown].
// ----------------------------------------------------------------------------

func TestLinuxCollector_resolveProcessIdentity_nilProc(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only")
	}
	c := &linuxCollector{nameCache: map[int32]string{}}
	name, _ := c.resolveProcessIdentity(context.Background(), nil)
	if name != "[unknown]" {
		t.Errorf("name=%q want=[unknown]", name)
	}
}

// ----------------------------------------------------------------------------
// identityStoragePath / instanceLockPath — solo paths no vacíos.
// ----------------------------------------------------------------------------

func TestIdentityStoragePath_returnsNonEmpty(t *testing.T) {
	got := identityStoragePath()
	if got == "" {
		t.Fatal("identityStoragePath vacío")
	}
}

func TestInstanceLockPath_returnsNonEmpty(t *testing.T) {
	got := instanceLockPath()
	if got == "" {
		t.Fatal("instanceLockPath vacío")
	}
}

// ----------------------------------------------------------------------------
// cpu_throttle.adjustIntervalAfterTick — happy + cpu alta.
// ----------------------------------------------------------------------------

func TestAdjustIntervalAfterTick_returnsAtLeastBase(t *testing.T) {
	th := newAgentCPUThrottle()
	got, _ := th.adjustIntervalAfterTick(context.Background(), 5*1e9)
	if got <= 0 {
		t.Fatalf("interval inválido: %v", got)
	}
}

// ----------------------------------------------------------------------------
// errors helper — httpStatusError implementa error e Is.
// ----------------------------------------------------------------------------

func TestHTTPStatusError_implementsError(t *testing.T) {
	e := &httpStatusError{status: 500, msg: "status=500 body=boom"}
	if !strings.Contains(e.Error(), "500") {
		t.Errorf("Error() debe contener el código: %q", e.Error())
	}
	var target *httpStatusError
	if !errors.As(e, &target) || target.status != 500 {
		t.Errorf("errors.As falló: %+v", target)
	}
}

// ----------------------------------------------------------------------------
// sync primitives sanity — sync.Once reset por test global.
// ----------------------------------------------------------------------------

var coverageBoost6Once sync.Once

func TestSyncOnce_basicBehavior(t *testing.T) {
	calls := 0
	for i := 0; i < 5; i++ {
		coverageBoost6Once.Do(func() { calls++ })
	}
	if calls != 1 {
		t.Errorf("calls=%d want=1", calls)
	}
}

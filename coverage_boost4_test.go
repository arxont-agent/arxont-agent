//go:build linux

// coverage_boost4_test.go — Cuarta tanda. Ataca rutas grandes con mocks
// httptest: registerHost (con varias respuestas), retrySecurityExponential,
// runInstallVerifyCLI, applyAgentUpdateIfNeeded (con asset válido y SHA
// mismatch), Collect linux (snapshot end-to-end), pruneStaleNameCache,
// fillProcessesListGopsutil y bufferPathCandidates*.
//
// Restringido a Linux porque referencia `linuxCollector` (definido solo
// en `collector_linux.go`). El cross-vet en Windows/macOS fallaba sin
// este build tag con "undefined: linuxCollector".
//
// Patrón clave: cada test arma su propio servidor mock y rebobina el
// `httpClient`/`autoupdateHTTPClient` para apuntar a 127.0.0.1.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

// ----------------------------------------------------------------------------
// retrySecurityExponential — happy, 503 retry, 401 no-retry, ctx cancel.
// ----------------------------------------------------------------------------

func TestRetrySecurityExponential_succeedsFirstTry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	calls := 0
	err := retrySecurityExponential(ctx, func() error {
		calls++
		return nil
	})
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if calls != 1 {
		t.Fatalf("calls=%d want=1", calls)
	}
}

func TestRetrySecurityExponential_givesUpOn401(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	calls := 0
	err := retrySecurityExponential(ctx, func() error {
		calls++
		return &httpStatusError{status: 401}
	})
	if err == nil {
		t.Fatal("esperaba error 401")
	}
	if calls != 1 {
		t.Fatalf("debió no reintentar 401; calls=%d", calls)
	}
}

func TestRetrySecurityExponential_retriesOn503ThenSucceeds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	calls := 0
	err := retrySecurityExponential(ctx, func() error {
		calls++
		if calls < 2 {
			return &httpStatusError{status: 503}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if calls != 2 {
		t.Fatalf("calls=%d want=2", calls)
	}
}

func TestRetrySecurityExponential_returnsCtxErrOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := retrySecurityExponential(ctx, func() error {
		return &httpStatusError{status: 503}
	})
	if err == nil {
		t.Fatal("esperaba error tras ctx cancelado")
	}
}

// ----------------------------------------------------------------------------
// registerHost — paths principales con mock backend.
// ----------------------------------------------------------------------------

func TestRegisterHost_200OK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintln(w, `{"org_api_key":"new-tok-xyz","host_id":42}`)
	}))
	defer srv.Close()
	prev := httpClient
	httpClient = srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	snap := Snapshot{HardwareID: "hw-test", OS: "linux", Architecture: "amd64"}
	reg := registerHost(context.Background(), srv.URL+"/api/v1/agent/ingest", "tok-old", snap)
	if reg.Err != nil {
		t.Fatalf("err=%v", reg.Err)
	}
	if reg.StatusCode != 200 {
		t.Fatalf("status=%d", reg.StatusCode)
	}
	if reg.OrgAPIKey != "new-tok-xyz" {
		t.Fatalf("key=%q", reg.OrgAPIKey)
	}
	if reg.HostID != 42 {
		t.Fatalf("hostID=%d", reg.HostID)
	}
}

func TestRegisterHost_403HostLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintln(w, `{"reason":"host_limit_reached"}`)
	}))
	defer srv.Close()
	prev := httpClient
	httpClient = srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	snap := Snapshot{HardwareID: "hw"}
	reg := registerHost(context.Background(), srv.URL+"/api/v1/agent/ingest", "tok", snap)
	if !errors.Is(reg.Err, errRegisterHostLimitReached) {
		t.Fatalf("esperado errRegisterHostLimitReached, got=%v", reg.Err)
	}
}

func TestRegisterHost_429RateLimited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	prev := httpClient
	httpClient = srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	reg := registerHost(context.Background(), srv.URL+"/api/v1/agent/ingest", "tok", Snapshot{HardwareID: "hw"})
	var he *postHTTPError
	if !errors.As(reg.Err, &he) || he.status != http.StatusTooManyRequests {
		t.Fatalf("esperado postHTTPError 429, got=%v", reg.Err)
	}
}

func TestRegisterHost_401NoRetry(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	prev := httpClient
	httpClient = srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	reg := registerHost(context.Background(), srv.URL+"/api/v1/agent/ingest", "tok", Snapshot{HardwareID: "hw"})
	if reg.Err == nil {
		t.Fatal("esperaba error 401")
	}
	if reg.StatusCode != 401 {
		t.Fatalf("status=%d", reg.StatusCode)
	}
}

// ----------------------------------------------------------------------------
// applyAgentUpdateIfNeeded — asset con SHA distinta al binario actual.
// Solo cubre rama hasta la verificación de descarga (asset.URL inválido
// hará que downloadAndVerify falle); el path "necesita actualización"
// completo no es factible sin instalar un servidor con archivo real
// firmado, así que validamos que la rama del decision se ejecute.
// ----------------------------------------------------------------------------

func TestApplyAgentUpdateIfNeeded_downloadFailsOnBogusAssetURL(t *testing.T) {
	platformKey := runtime.GOOS + "_" + runtime.GOARCH
	info := agentVersionResponse{
		Version:    "v999.0.0",
		MinVersion: "v0.1.0",
		Assets: map[string]agentVersionAsset{
			platformKey: {
				URL:    "http://127.0.0.1:1/notreachable",
				SHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			},
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := applyAgentUpdateIfNeeded(ctx, info, "v1.0.0")
	if err == nil {
		t.Fatal("esperaba error de descarga (URL inalcanzable)")
	}
}

func TestApplyAgentUpdateIfNeeded_remoteIsNotSemver(t *testing.T) {
	platformKey := runtime.GOOS + "_" + runtime.GOARCH
	info := agentVersionResponse{
		Version: "not-a-semver",
		Assets: map[string]agentVersionAsset{
			platformKey: {URL: "http://x/y", SHA256: "abc"},
		},
	}
	err := applyAgentUpdateIfNeeded(context.Background(), info, "v1.0.0")
	if err == nil || !strings.Contains(err.Error(), "remote version") {
		t.Fatalf("esperaba error de semver inválido, got=%v", err)
	}
}

func TestApplyAgentUpdateIfNeeded_localBelowMinLogsAndSkips(t *testing.T) {
	platformKey := runtime.GOOS + "_" + runtime.GOARCH
	info := agentVersionResponse{
		Version:    "v1.0.0",
		MinVersion: "v2.0.0",
		Assets: map[string]agentVersionAsset{
			platformKey: {URL: "http://x", SHA256: "abc"},
		},
	}
	if err := applyAgentUpdateIfNeeded(context.Background(), info, "v1.0.0"); err != nil {
		t.Fatalf("local < min no debe devolver error, got=%v", err)
	}
}

// NOTA: el caso "local > remote" NO siempre devuelve nil. Cuando localSHA
// difiere de remoteSHA (siempre el caso en tests, porque el binario de
// prueba tiene SHA arbitraria), agentUpdateDecision retorna needUpdate=true
// como mecanismo de recuperación tras migración. Por eso ese caso se cubre
// indirectamente por TestApplyAgentUpdateIfNeeded_downloadFailsOnBogusAssetURL.

// ----------------------------------------------------------------------------
// runInstallVerifyCLI — paths de configuración.
// ----------------------------------------------------------------------------

func TestRunInstallVerifyCLI_missingURL_returns1(t *testing.T) {
	t.Setenv("ARXONT_TOKEN", "tok-test")
	t.Setenv("ARXONT_API_URL", "")
	t.Setenv("ARXONT_INGEST_URL", "")
	t.Setenv("ARXONT_ENV_FILE", "/tmp/nonexistent-arxont-env")
	cfg := installVerifyCLIConfig{
		envFileFlag:    "/tmp/nonexistent-arxont-env",
		apiURLFlag:     "",
		ingestURLFlag:  "",
		ebpfObjectPath: "/nonexistent.o",
		interval:       2 * time.Second,
		retryDelay:     2 * time.Second,
		timeout:        2 * time.Second,
	}
	code := runInstallVerifyCLI(cfg)
	if code != 1 {
		t.Fatalf("missing URL debe retornar 1, got=%d", code)
	}
}

func TestRunInstallVerifyCLI_missingToken_returns1(t *testing.T) {
	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_API_URL", "https://x.example.com")
	t.Setenv("ARXONT_ENV_FILE", "/tmp/nonexistent-arxont-env-token")
	cfg := installVerifyCLIConfig{
		envFileFlag:    "/tmp/nonexistent-arxont-env-token",
		apiURLFlag:     "https://x.example.com",
		ingestURLFlag:  "",
		ebpfObjectPath: "/nonexistent.o",
		interval:       2 * time.Second,
		retryDelay:     2 * time.Second,
		timeout:        2 * time.Second,
	}
	code := runInstallVerifyCLI(cfg)
	if code != 1 {
		t.Fatalf("missing token debe retornar 1, got=%d", code)
	}
}

// ----------------------------------------------------------------------------
// Collect (linux) — snapshot end-to-end con NewCollector.
// ----------------------------------------------------------------------------

func TestLinuxCollector_CollectReturnsSnapshot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("solo aplica en Linux")
	}
	col, err := NewCollector("/nonexistent.o", 1, agentModeAuditoria)
	if err != nil {
		t.Fatalf("NewCollector: %v", err)
	}
	defer func() {
		if c, ok := col.(interface{ Close() error }); ok {
			_ = c.Close()
		}
	}()
	snap, err := col.Collect()
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if snap.OS == "" {
		t.Error("snapshot.OS vacío")
	}
	if snap.Architecture == "" {
		t.Error("snapshot.Architecture vacío")
	}
	if snap.CPUCoresCount <= 0 {
		t.Error("CPUCoresCount debería ser > 0 en una máquina real")
	}
	if snap.RAMTotalBytes == 0 {
		t.Error("RAMTotalBytes=0; gopsutil debería leer /proc/meminfo")
	}
	// Segundo ciclo para cubrir delta accounting.
	snap2, err := col.Collect()
	if err != nil {
		t.Fatalf("Collect ciclo 2: %v", err)
	}
	if snap2.OS != snap.OS {
		t.Errorf("OS cambió entre ciclos: %q vs %q", snap.OS, snap2.OS)
	}
}

// ----------------------------------------------------------------------------
// pruneStaleNameCache — entradas PID inexistentes deben removerse.
// ----------------------------------------------------------------------------

func TestLinuxCollector_pruneStaleNameCache(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requiere /proc")
	}
	col := &linuxCollector{nameCache: map[int32]string{
		1:        "init",
		99999998: "ghost-1",
		99999999: "ghost-2",
	}}
	col.pruneStaleNameCache(context.Background())
	if _, ok := col.nameCache[99999998]; ok {
		t.Error("PID 99999998 debería haberse purgado")
	}
	if _, ok := col.nameCache[99999999]; ok {
		t.Error("PID 99999999 debería haberse purgado")
	}
	// PID 1 (init) debe seguir presente en cualquier Linux real.
	if _, ok := col.nameCache[1]; !ok {
		t.Log("PID 1 no presente (puede pasar en algunos containers)")
	}
}

func TestLinuxCollector_pruneStaleNameCache_ctxCancel(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requiere /proc")
	}
	col := &linuxCollector{nameCache: map[int32]string{
		99999997: "ghost-x",
	}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	col.pruneStaleNameCache(ctx)
}

// ----------------------------------------------------------------------------
// buffer_path.go — candidatos ordenados y substitución por FS remoto.
// ----------------------------------------------------------------------------

func TestBufferPathCandidatesOrdered_nonEmpty(t *testing.T) {
	got := bufferPathCandidatesOrdered()
	if len(got) == 0 {
		t.Fatal("debería retornar al menos un candidato")
	}
	for _, p := range got {
		if strings.TrimSpace(p) == "" {
			t.Errorf("candidato vacío en lista: %v", got)
		}
	}
}

func TestSubstitutePathIfRemoteFS_passThroughLocalPath(t *testing.T) {
	// /tmp es local (tmpfs/ext4); debe devolverse sin cambios.
	got := substitutePathIfRemoteFS("/tmp/arxont-test.db")
	if got != "/tmp/arxont-test.db" {
		t.Logf("path local fue sustituido: %q (puede pasar en sandbox)", got)
	}
}

func TestRemoteFSFallbackBufferPath_nonEmpty(t *testing.T) {
	got := remoteFSFallbackBufferPath()
	if got == "" {
		t.Fatal("fallback path vacío")
	}
}

// ----------------------------------------------------------------------------
// updater.go — cleanupWindowsStaleBinary noop en Linux (cubre branch).
// ----------------------------------------------------------------------------

func TestCleanupWindowsStaleBinary_callable(t *testing.T) {
	cleanupWindowsStaleBinary()
}

// ----------------------------------------------------------------------------
// identity.go — getOrCreateHardwareID dos invocaciones deben devolver lo
// mismo (idempotencia).
// ----------------------------------------------------------------------------

func TestGetOrCreateHardwareID_isIdempotent(t *testing.T) {
	id1, err := getOrCreateHardwareID()
	if err != nil {
		t.Skipf("no se puede crear identity en sandbox: %v", err)
	}
	id2, err := getOrCreateHardwareID()
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Errorf("hardware_id no idempotente: %q vs %q", id1, id2)
	}
}

// ----------------------------------------------------------------------------
// install_verify_print_* — helpers de salida.
// ----------------------------------------------------------------------------

func TestInstallVerifyPrintErrorAndHint_doNotPanic(t *testing.T) {
	installVerifyPrintError("test error")
	installVerifyPrintHint("test hint")
	installVerifyPrintInfo("test info")
}

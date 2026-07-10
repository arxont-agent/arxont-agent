package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/kardianos/service"
	"golang.org/x/mod/semver"
)

const (
	defaultAutoUpdateInitialDelay = 30 * time.Second
	defaultAutoUpdateInterval     = 6 * time.Hour
	minAutoUpdateInterval         = 5 * time.Minute
	maxAutoUpdateInterval         = 168 * time.Hour // 7 días
	maxAutoUpdateInitialDelay     = 24 * time.Hour
	autoUpdateHTTPTimeout         = 10 * time.Second

	autoupdateHealthFileName       = ".health"
	autoupdateSwapPendingFileName  = ".swap_pending"
	autoupdateRollbackGracePeriod  = 10 * time.Minute

	// Valor por defecto en código; la comparación en verifyAgentUpdateAssetSignature usa esta constante.
	agentUpdatePublicKeyPlaceholder = "REPLACE_WITH_BASE64_ED25519_PUBLIC_KEY"
)

// agentHealthMarker registra el primer ciclo exitoso tras un swap de autoupdate.
type agentHealthMarker struct {
	HealthyAt string `json:"healthy_at"`
}

// autoupdateHTTPClient es el cliente HTTP usado por el autoupdate.
//
// Usa el mismo transport hardened que el cliente de ingesta (TLS 1.2+, proxy
// del sistema, CA bundle corporativa opcional vía ARXONT_CA_BUNDLE) pero con
// ResponseHeaderTimeout=0 para no abortar descargas de binarios grandes en
// redes lentas. El timeout por request se aplica vía ctx.WithTimeout en cada
// llamada (autoUpdateHTTPTimeout para metadata, *6 para descargas).
//
// Se mantiene como variable (no const) para que los tests puedan sustituirla
// por el client de un httptest.NewTLSServer con cert autofirmado.
var autoupdateHTTPClient = &http.Client{
	Transport: buildHTTPTransport(defaultAutoupdateTransportOptions()),
}

// agentUpdatePublicKey es la clave pública Ed25519 (base64) para verificar releases en autoupdate.
// Debe ser var (no const) para que -ldflags="-X main.agentUpdatePublicKey=..." funcione en build.sh.
// Inyección automática: ~/arxont-keys/public.b64 o ARXONT_AGENT_UPDATE_PUBKEY (ver AGENT.md §10.7).
var agentUpdatePublicKey = agentUpdatePublicKeyPlaceholder

type agentVersionAsset struct {
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature,omitempty"`
}

type agentVersionResponse struct {
	Version     string                       `json:"version"`
	MinVersion  string                       `json:"min_version"`
	ForceUpdate bool                         `json:"force_update,omitempty"`
	Assets      map[string]agentVersionAsset `json:"assets"`
}

// resolveEnvDuration lee ARXONT_AGENT_UPDATE_* (p. ej. 6h, 30m) y acota el valor.
func resolveEnvDuration(envKey string, defaultVal, minVal, maxVal time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(envKey))
	if raw == "" {
		return defaultVal
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < minVal || d > maxVal {
		logWarn("config", "duración de autoupdate inválida; usando valor por defecto", map[string]any{
			"env":     envKey,
			"raw":     raw,
			"error":   errString(err),
			"min":     minVal.String(),
			"max":     maxVal.String(),
			"default": defaultVal.String(),
		})
		return defaultVal
	}
	return d
}

func resolveAutoUpdateInitialDelay() time.Duration {
	return resolveEnvDuration(
		"ARXONT_AGENT_UPDATE_INITIAL_DELAY",
		defaultAutoUpdateInitialDelay,
		0,
		maxAutoUpdateInitialDelay,
	)
}

func resolveAutoUpdateInterval() time.Duration {
	return resolveEnvDuration(
		"ARXONT_AGENT_UPDATE_INTERVAL",
		defaultAutoUpdateInterval,
		minAutoUpdateInterval,
		maxAutoUpdateInterval,
	)
}

func agentVersionURLFromIngest(ingestURL string) string {
	return derivedEndpoint(ingestURL, pathConsolidatedVersion)
}

// agentReleaseSemverRE exige forma X.Y.Z (opcional prerelease/build). Evita que cadenas
// como "7901173" se interpreten como v7901173.0.0 vía semver.Canonical.
var agentReleaseSemverRE = regexp.MustCompile(`(?i)^v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z][-0-9A-Za-z.]*)?)?(?:\+([0-9A-Za-z][-0-9A-Za-z.]*)?)?$`)

// parseAgentReleaseSemver devuelve semver canónica solo para releases X.Y.Z del proyecto.
func parseAgentReleaseSemver(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", false
	}
	if !agentReleaseSemverRE.MatchString(v) {
		return "", false
	}
	raw := v
	if !strings.HasPrefix(raw, "v") {
		raw = "v" + raw
	}
	canon := semver.Canonical(raw)
	if !semver.IsValid(canon) {
		return "", false
	}
	return canon, true
}

func sha256HexFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func sha256HexEqual(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// agentUpdateDecision indica si debe descargarse el asset remoto.
// Si la semver coincide pero el SHA256 del binario en disco difiere, se actualiza (rebuild misma versión).
// Si la versión local no es semver X.Y.Z (hash git, número suelto), se usa SHA256 frente al catálogo.
// forceUpdate prioriza alineación por SHA256 aunque la semver local parezca más nueva (rollout urgente).
func agentUpdateDecision(localVersion, remoteVersion, minVersion, localSHA, remoteSHA string, forceUpdate bool) (needUpdate bool, skipReason string) {
	remoteCanon, remoteOK := parseAgentReleaseSemver(remoteVersion)
	if !remoteOK {
		return false, "remote version is not valid semver"
	}
	if forceUpdate && strings.TrimSpace(remoteSHA) != "" && !sha256HexEqual(localSHA, remoteSHA) {
		return true, "force_update: sha256 mismatch"
	}
	minCanon, minOK := parseAgentReleaseSemver(minVersion)
	localCanon, localOK := parseAgentReleaseSemver(localVersion)

	if localOK && minOK && semver.Compare(localCanon, minCanon) < 0 {
		return false, "local below min_version"
	}
	if minOK && semver.Compare(remoteCanon, minCanon) < 0 {
		return false, "remote below min_version"
	}

	if localOK {
		switch semver.Compare(remoteCanon, localCanon) {
		case 1:
			return true, ""
		case -1:
			// Recuperación tras migración (p. ej. local 7901173.0.1 y catálogo 1.0.N): priorizar SHA256.
			if !sha256HexEqual(localSHA, remoteSHA) {
				return true, ""
			}
			return false, "local semver newer than remote"
		default:
			if sha256HexEqual(localSHA, remoteSHA) {
				return false, "semver and sha256 current"
			}
			return true, ""
		}
	}

	if sha256HexEqual(localSHA, remoteSHA) {
		return false, "sha256 current (local version not release semver)"
	}
	return true, ""
}

// runAutoUpdater consulta el backend periódicamente (por defecto cada 6h, tras 30s de arranque)
// para autoupdate con SHA256 y firma Ed25519 obligatoria en release (AgentVersion != "dev"). SIGUSR1 fuerza comprobación.
func runAutoUpdater(ctx context.Context, ingestURL, localVersion string) {
	if service.Interactive() {
		return
	}
	cleanupWindowsStaleBinary()

	initialDelay := resolveAutoUpdateInitialDelay()
	interval := resolveAutoUpdateInterval()
	logInfo("autoupdate", "autoupdate habilitado en modo servicio", map[string]any{
		"initial_delay": initialDelay.String(),
		"interval":      interval.String(),
	})

	go func() {
		sigCh := make(chan os.Signal, 1)
		registerAutoUpdateSignal(sigCh)
		defer unregisterAutoUpdateSignal(sigCh)

		if exePath, err := os.Executable(); err == nil {
			if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
				maybeRollbackFailedAutoupdate(resolved)
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(initialDelay):
		}
		tryAutoUpdate(ctx, ingestURL, localVersion)
		if exePath, err := os.Executable(); err == nil {
			if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
				maybeFinalizeAutoupdateBackup(resolved)
			}
		}

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-sigCh:
				logInfo("autoupdate", "comprobación forzada (señal)", nil)
				tryAutoUpdate(ctx, ingestURL, localVersion)
			case <-ticker.C:
				tryAutoUpdate(ctx, ingestURL, localVersion)
				if exePath, err := os.Executable(); err == nil {
					if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
						maybeFinalizeAutoupdateBackup(resolved)
					}
				}
			}
		}
	}()
}

func tryAutoUpdate(ctx context.Context, ingestURL, localVersion string) {
	if ctx.Err() != nil {
		return
	}
	info, ok, err := fetchAgentVersionInfo(ctx, ingestURL)
	if err != nil {
		logWarn("autoupdate", "consulta de versión fallida; se reintentará en el próximo intervalo", map[string]any{
			"error": err.Error(),
		})
		return
	}
	if !ok {
		logInfo("autoupdate", "sin versión activa en backend (204)", nil)
		return
	}
	if info.ForceUpdate {
		logInfo("autoupdate", "backend solicitó comprobación prioritaria (force_update)", map[string]any{
			"remote_version": info.Version,
		})
	}
	if err := applyAgentUpdateIfNeeded(ctx, info, localVersion); err != nil {
		logError("autoupdate", "actualización fallida", map[string]any{"error": err.Error()})
	}
}

func fetchAgentVersionInfo(ctx context.Context, ingestURL string) (agentVersionResponse, bool, error) {
	reqCtx, cancel := context.WithTimeout(ctx, autoUpdateHTTPTimeout)
	defer cancel()

	url := agentVersionURLFromIngest(ingestURL)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return agentVersionResponse{}, false, err
	}
	req.Header.Set("User-Agent", userAgentString())
	resp, err := autoupdateHTTPClient.Do(req)
	if err != nil {
		return agentVersionResponse{}, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		return agentVersionResponse{}, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return agentVersionResponse{}, false, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	var info agentVersionResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err != nil {
		return agentVersionResponse{}, false, err
	}
	return info, true, nil
}

func applyAgentUpdateIfNeeded(ctx context.Context, info agentVersionResponse, localVersion string) error {
	platformKey := runtime.GOOS + "_" + runtime.GOARCH
	asset, found := info.Assets[platformKey]
	if !found {
		logWarn("autoupdate", "sin asset para esta plataforma en el catálogo", map[string]any{
			"platform": platformKey, "remote_version": info.Version,
		})
		return nil
	}
	if strings.TrimSpace(asset.URL) == "" || strings.TrimSpace(asset.SHA256) == "" {
		logWarn("autoupdate", "asset incompleto (falta url o sha256)", map[string]any{
			"platform": platformKey, "remote_version": info.Version,
		})
		return nil
	}

	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	exePath, err = filepath.EvalSymlinks(exePath)
	if err != nil {
		return err
	}

	localSHA, err := sha256HexFile(exePath)
	if err != nil {
		return fmt.Errorf("hash local: %w", err)
	}

	needUpdate, skipReason := agentUpdateDecision(localVersion, info.Version, info.MinVersion, localSHA, asset.SHA256, info.ForceUpdate)
	if !needUpdate {
		switch skipReason {
		case "remote version is not valid semver":
			return errors.New(skipReason)
		case "local below min_version":
			logWarn("autoupdate", "agente por debajo de min_version requerida; actualización automática omitida", map[string]any{
				"local": localVersion, "min_version": info.MinVersion,
			})
		case "remote below min_version":
			logWarn("autoupdate", "versión remota por debajo de min_version publicada; no se actualiza", map[string]any{
				"remote": info.Version, "min_version": info.MinVersion,
			})
		case "local semver newer than remote":
			logWarn("autoupdate", "versión local por encima de la remota; no se actualiza", map[string]any{
				"local": localVersion, "remote": info.Version,
			})
		default:
			logInfo("autoupdate", "sin actualización necesaria", map[string]any{
				"local": localVersion, "remote": info.Version,
				"reason": skipReason, "local_sha256": localSHA, "remote_sha256": asset.SHA256,
			})
		}
		return nil
	}

	tempPath := exePath + ".new"
	if err := downloadAndVerify(ctx, asset.URL, tempPath, asset.SHA256, asset.Signature); err != nil {
		_ = os.Remove(tempPath)
		return err
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(tempPath, 0o755); err != nil {
			_ = os.Remove(tempPath)
			return err
		}
	}

	if err := swapAgentBinary(exePath, tempPath); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	if err := writeAutoupdateSwapPending(exePath); err != nil {
		logWarn("autoupdate", "no se pudo registrar swap pendiente", map[string]any{"error": err.Error()})
	}

	logInfo("autoupdate", "binario actualizado; reinicio pendiente", map[string]any{
		"previous_version": localVersion,
		"new_version":      info.Version,
		"platform":         platformKey,
	})

	waitForCollectionCycleIdle(ctx)
	return restartAgentProcess(exePath)
}

func verifyEd25519Signature(pubKeyBase64, message, sigBase64 string) error {
	pubRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubKeyBase64))
	if err != nil {
		return fmt.Errorf("decode public key: %w", err)
	}
	if len(pubRaw) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid public key length: %d", len(pubRaw))
	}
	sigRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigBase64))
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	if len(sigRaw) != ed25519.SignatureSize {
		return fmt.Errorf("invalid signature length: %d", len(sigRaw))
	}
	if !ed25519.Verify(ed25519.PublicKey(pubRaw), []byte(message), sigRaw) {
		return errors.New("ed25519 signature verification failed")
	}
	return nil
}

func verifyAgentUpdateAssetSignature(sha256Hex, signatureB64 string) error {
	pub := strings.TrimSpace(agentUpdatePublicKey)
	sig := strings.TrimSpace(signatureB64)

	if pub == agentUpdatePublicKeyPlaceholder || pub == "" {
		if strings.TrimSpace(AgentVersion) != "dev" {
			return errors.New("Ed25519 obligatorio en builds de producción: compilar con -X main.agentUpdatePublicKey=<clave>")
		}
		logWarn("autoupdate", "sin clave Ed25519 — modo desarrollo", nil)
		return nil
	}

	if sig == "" {
		return errors.New("asset sin firma Ed25519 — actualización rechazada (el catálogo debe incluir signature para este asset)")
	}

	if err := verifyEd25519Signature(pub, sha256Hex, sig); err != nil {
		return fmt.Errorf("agent update signature: %w", err)
	}
	return nil
}

// requireHTTPSForAgentUpdateDownload exige https:// en la URL del asset de autoupdate
// (sin bypass tipo --allow-insecure; distinto de la URL de ingesta).
func requireHTTPSForAgentUpdateDownload(rawURL string) error {
	u := strings.TrimSpace(rawURL)
	if strings.HasPrefix(strings.ToLower(u), "https://") {
		return nil
	}
	logWarn("autoupdate", "[ARXONT] ADVERTENCIA: URL de actualización no usa HTTPS — descarga cancelada por seguridad", map[string]any{
		"url": u,
	})
	return errors.New("agent update download URL must use https://")
}

func downloadAndVerify(ctx context.Context, url, destPath, expectedSHA, signatureB64 string) error {
	if err := requireHTTPSForAgentUpdateDownload(url); err != nil {
		return err
	}

	reqCtx, cancel := context.WithTimeout(ctx, autoUpdateHTTPTimeout*6)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgentString())
	resp, err := autoupdateHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download status %d", resp.StatusCode)
	}

	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	got := hex.EncodeToString(h.Sum(nil))
	want := strings.ToLower(strings.TrimSpace(expectedSHA))
	if got != want {
		return fmt.Errorf("sha256 mismatch: got %s want %s", got, want)
	}
	if err := verifyAgentUpdateAssetSignature(got, signatureB64); err != nil {
		return err
	}
	return nil
}

func swapAgentBinary(currentPath, newPath string) error {
	if runtime.GOOS == "windows" {
		oldPath := currentPath + ".old"
		_ = os.Remove(oldPath)
		if err := os.Rename(currentPath, oldPath); err != nil {
			return err
		}
		if err := os.Rename(newPath, currentPath); err != nil {
			_ = os.Rename(oldPath, currentPath)
			return err
		}
		return nil
	}
	// Unix: backup .old antes del swap para rollback si el nuevo binario falla.
	backupPath := currentPath + ".old"
	_ = os.Remove(backupPath)
	if err := os.Rename(currentPath, backupPath); err != nil {
		return fmt.Errorf("backup pre-swap falló: %w", err)
	}
	if err := os.Rename(newPath, currentPath); err != nil {
		_ = os.Rename(backupPath, currentPath)
		return fmt.Errorf("swap falló, backup restaurado: %w", err)
	}
	// Conservar backupPath (.old) hasta el primer ciclo exitoso (ver .health / maybeFinalizeAutoupdateBackup).
	return nil
}

func autoupdateSidecarPath(exePath, name string) string {
	return filepath.Join(filepath.Dir(exePath), name)
}

func writeAutoupdateSwapPending(exePath string) error {
	pending := autoupdateSidecarPath(exePath, autoupdateSwapPendingFileName)
	_ = os.Remove(autoupdateSidecarPath(exePath, autoupdateHealthFileName))
	payload, err := json.Marshal(map[string]string{
		"swapped_at": time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		return err
	}
	return os.WriteFile(pending, payload, 0o600)
}

// markAutoupdateHealthyAfterCycle escribe .health tras el primer ingest exitoso post-swap.
func markAutoupdateHealthyAfterCycle() {
	exePath, err := os.Executable()
	if err != nil {
		return
	}
	exePath, err = filepath.EvalSymlinks(exePath)
	if err != nil {
		return
	}
	pending := autoupdateSidecarPath(exePath, autoupdateSwapPendingFileName)
	if _, err := os.Stat(pending); err != nil {
		return
	}
	healthPath := autoupdateSidecarPath(exePath, autoupdateHealthFileName)
	if _, err := os.Stat(healthPath); err == nil {
		return
	}
	marker := agentHealthMarker{HealthyAt: time.Now().UTC().Format(time.RFC3339Nano)}
	raw, err := json.Marshal(marker)
	if err != nil {
		return
	}
	_ = os.WriteFile(healthPath, raw, 0o600)
}

func readAutoupdateSidecarTime(path string) (time.Time, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, false
	}
	var generic map[string]string
	if err := json.Unmarshal(raw, &generic); err != nil {
		return time.Time{}, false
	}
	for _, key := range []string{"swapped_at", "healthy_at"} {
		if ts := strings.TrimSpace(generic[key]); ts != "" {
			if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
				return t.UTC(), true
			}
		}
	}
	return time.Time{}, false
}

func maybeRollbackFailedAutoupdate(exePath string) {
	pendingPath := autoupdateSidecarPath(exePath, autoupdateSwapPendingFileName)
	swapAt, ok := readAutoupdateSidecarTime(pendingPath)
	if !ok {
		return
	}
	healthPath := autoupdateSidecarPath(exePath, autoupdateHealthFileName)
	if healthyAt, ok := readAutoupdateSidecarTime(healthPath); ok && healthyAt.After(swapAt) {
		return
	}
	if time.Since(swapAt) < autoupdateRollbackGracePeriod {
		return
	}
	backupPath := exePath + ".old"
	if _, err := os.Stat(backupPath); err != nil {
		_ = os.Remove(pendingPath)
		return
	}
	if err := os.Rename(backupPath, exePath); err != nil {
		logError("autoupdate", "rollback falló: no se pudo restaurar .old", map[string]any{"error": err.Error()})
		return
	}
	_ = os.Remove(pendingPath)
	_ = os.Remove(healthPath)
	logWarn("autoupdate", "rollback automático: binario nuevo sin ciclo exitoso; restaurado .old", map[string]any{
		"swap_at": swapAt,
	})
}

func maybeFinalizeAutoupdateBackup(exePath string) {
	pendingPath := autoupdateSidecarPath(exePath, autoupdateSwapPendingFileName)
	swapAt, ok := readAutoupdateSidecarTime(pendingPath)
	if !ok {
		return
	}
	healthPath := autoupdateSidecarPath(exePath, autoupdateHealthFileName)
	healthyAt, healthy := readAutoupdateSidecarTime(healthPath)
	if !healthy || !healthyAt.After(swapAt) {
		return
	}
	backupPath := exePath + ".old"
	_ = os.Remove(backupPath)
	_ = os.Remove(pendingPath)
	_ = os.Remove(healthPath)
	logInfo("autoupdate", "backup .old eliminado tras ciclo exitoso", map[string]any{
		"healthy_at": healthyAt,
	})
}

func waitForCollectionCycleIdle(ctx context.Context) {
	deadline := time.Now().Add(15 * time.Minute)
	for collectionCycleInProgress() {
		if ctx.Err() != nil || time.Now().After(deadline) {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func restartAgentProcess(exePath string) error {
	// Bloque C #20: filtrar args desconocidos antes de exec/syscall.Exec.
	// Si el nuevo binario removió un flag, dejarlo en la cmdline mata el
	// proceso al hacer flag.Parse() y systemd entra en restart loop sin
	// disparar rollback (el .health nunca se marca).
	cleanedArgs, dropped := filterArgsForRestart(os.Args, stableAgentFlags())
	if len(dropped) > 0 {
		logWarn("autoupdate", "flags desconocidos descartados antes del restart (compat forward)", map[string]any{
			"dropped_flags": dropped,
			"new_binary":    exePath,
		})
	}
	env := os.Environ()

	if runtime.GOOS == "windows" {
		cmd := exec.Command(exePath, cleanedArgs[1:]...)
		cmd.Env = env
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			return err
		}
		os.Exit(0)
	}

	notifyStopping()
	return syscall.Exec(exePath, cleanedArgs, env)
}

func cleanupWindowsStaleBinary() {
	if runtime.GOOS != "windows" {
		return
	}
	exePath, err := os.Executable()
	if err != nil {
		return
	}
	_ = os.Remove(exePath + ".old")
}

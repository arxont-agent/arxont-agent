// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2024 ARXONT
//
// main_runtime.go
//
// Punto de entrada productivo del agente ARXONT con soporte multi-tenant por
// API_KEY, envío HTTP al backend y abstracción de recolección por plataforma.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/kardianos/service"
	"github.com/shirou/gopsutil/v3/cpu"
)

const (
	defaultSecurityHeartbeatInterval = 1 * time.Hour
	minSecurityHeartbeatInterval     = 15 * time.Minute
	maxSecurityHeartbeatInterval     = 24 * time.Hour
)

// ErrPanicRecovered indica que el ciclo de recolección abortó tras recuperar un panic.
var ErrPanicRecovered = errors.New("collection cycle panic recovered")

// runEntrypoint es invocado desde main.go; concentra flags, servicio del SO y
// el bucle de telemetría alineado con ingesta Ley 1931 / SCI.
// resolveSecurityHeartbeatInterval lee ARXONT_SECURITY_HEARTBEAT_INTERVAL (p. ej. 1h, 30m)
// y la acota entre 15 minutos y 24 horas (Green IT: no saturar el backend).
func resolveSecurityHeartbeatInterval() time.Duration {
	raw := strings.TrimSpace(os.Getenv("ARXONT_SECURITY_HEARTBEAT_INTERVAL"))
	if raw == "" {
		return defaultSecurityHeartbeatInterval
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < minSecurityHeartbeatInterval || d > maxSecurityHeartbeatInterval {
		logWarn("config", "ARXONT_SECURITY_HEARTBEAT_INTERVAL inválida o fuera de rango; usando valor por defecto", map[string]any{
			"raw":     raw,
			"error":   errString(err),
			"min":     minSecurityHeartbeatInterval.String(),
			"max":     maxSecurityHeartbeatInterval.String(),
			"default": defaultSecurityHeartbeatInterval.String(),
		})
		return defaultSecurityHeartbeatInterval
	}
	return d
}

func cloneSnapshotForHeartbeat(s Snapshot) Snapshot {
	out := s
	if len(s.ProcessesList) > 0 {
		out.ProcessesList = append([]ProcessTelemetry(nil), s.ProcessesList...)
	}
	return out
}

func runEntrypoint() {
	interval := flag.Duration("interval", 5*time.Second, "intervalo de captura de métricas")
	lowPower := flag.Bool("low-power", false, "modo bajo consumo: intervalo mínimo 60s (o ARXONT_LOW_POWER=1)")
	ebpfObjectPath := flag.String("ebpf-object", "internal/ebpf/cpu_tracker_bpfel.o", "ruta al objeto eBPF")
	envFileFlag := flag.String("env-file", "", "ruta del archivo env gestionado (sobrescribe ubicación por plataforma)")
	apiURLFlag := flag.String("api-url", "", "URL base del API o /api/ingest completa (o ARXONT_API_URL)")
	ingestURLFlag := flag.String("ingest-url", "", "URL completa de ingesta (sobrescribe --api-url; o ARXONT_INGEST_URL)")
	allowInsecure := flag.Bool("allow-insecure", false, "permitir esquema http:// en la URL de ingesta (solo desarrollo; inseguro)")
	retryDelay := flag.Duration("retry-delay", 5*time.Second, "espera local tras fallo de ciclo antes de continuar el ticker")
	modeFlag := flag.String("mode", "", "modo operativo: auditoria (default) o telemetria (o ARXONT_MODE)")
	install := flag.Bool("install", false, "registrar servicio, verificar primera ingesta con credencial primary y arrancar")
	installVerify := flag.Bool("install-verify", false, "espera la primera ingesta exitosa en ARXONT y sale (0=OK, 1=fallo); para scripts de instalación")
	installVerifyTimeout := flag.Duration("install-verify-timeout", 3*time.Minute, "tiempo máximo de --install-verify")
	uninstall := flag.Bool("uninstall", false, "eliminar el servicio del sistema")
	svcControl := flag.String("service", "", "control del servicio: start|stop|restart|install|uninstall (vía kardianos)")
	showVersion := flag.Bool("version", false, "imprime versión inyectada (AgentVersion), SHA256 del ejecutable y sale")
	diagFlag := flag.Bool("diag", false, "ejecuta diagnóstico de red (DNS/TCP/TLS/proxy/auth) e imprime un reporte JSON; útil en soporte de campo")
	showConfig := flag.Bool("show-config", false, "imprime la configuración efectiva en JSON (token redactado); read-only, seguro de ejecutar en producción")
	cloneRecover := flag.Bool("clone-recover", false, "recupera identidad tras conflicto de clon (ejecutar solo en la copia clonada)")
	cloneRecoverDry := flag.Bool("clone-recover-dry-run", false, "muestra los pasos de clone-recover sin aplicar cambios")
	flag.Parse()

	if *cloneRecoverDry {
		os.Exit(runCloneRecoverCLI(true))
	}
	if *cloneRecover {
		os.Exit(runCloneRecoverCLI(false))
	}

	if *diagFlag {
		os.Exit(runDiagCLI(*envFileFlag, *apiURLFlag, *ingestURLFlag, *allowInsecure))
	}

	if *showConfig {
		os.Exit(runShowConfigCLI(*envFileFlag, *apiURLFlag, *ingestURLFlag, *modeFlag, *interval, *lowPower))
	}

	if *showVersion {
		if err := printAgentVersionCLI(); err != nil {
			logFatal("version", "no se pudo leer versión del ejecutable", map[string]any{"error": err.Error()})
		}
		return
	}

	if *svcControl != "" {
		s, err := newServiceForInstall(nil)
		if err != nil {
			logFatal("service_control", "no se pudo inicializar servicio", map[string]any{"error": err.Error()})
		}
		if err := service.Control(s, *svcControl); err != nil {
			logFatal("service_control", "acción de servicio falló", map[string]any{"action": *svcControl, "error": err.Error()})
		}
		logInfo("service_control", "acción de servicio completada", map[string]any{"action": *svcControl})
		return
	}

	if *installVerify {
		if p := strings.TrimSpace(*envFileFlag); p != "" {
			_ = os.Setenv("ARXONT_ENV_FILE", p)
		}
		exitCode := runInstallVerifyCLI(installVerifyCLIConfig{
			envFileFlag:    *envFileFlag,
			apiURLFlag:     *apiURLFlag,
			ingestURLFlag:  *ingestURLFlag,
			allowInsecure:  *allowInsecure,
			ebpfObjectPath: *ebpfObjectPath,
			modeFlag:       *modeFlag,
			interval:       *interval,
			retryDelay:     *retryDelay,
			timeout:        *installVerifyTimeout,
		})
		os.Exit(exitCode)
	}

	if *install {
		if p := strings.TrimSpace(*envFileFlag); p != "" {
			_ = os.Setenv("ARXONT_ENV_FILE", p)
		}
		token, err := resolveAPIToken(*envFileFlag)
		if err != nil {
			logFatal("config", err.Error(), map[string]any{"hint": "export ARXONT_TOKEN=... y ARXONT_API_URL=..."})
		}
		ingestURL, err := resolveIngestURL(*ingestURLFlag, *apiURLFlag)
		if err != nil || strings.TrimSpace(ingestURL) == "" {
			logFatal("config", "URL de ingesta requerida para --install", map[string]any{
				"resolve_error": errString(err),
				"hint":          "use --api-url o ARXONT_API_URL=https://host (se añade /api/ingest si falta la ruta)",
			})
		}
		validateIngestURLOrExit(ingestURL, *allowInsecure)
		if err := installArxontService(token, ingestURL); err != nil {
			logFatal("service_install", err.Error(), nil)
		}
		verifyCfg := installVerifyCLIConfig{
			envFileFlag:    *envFileFlag,
			apiURLFlag:     *apiURLFlag,
			ingestURLFlag:  *ingestURLFlag,
			allowInsecure:  *allowInsecure,
			ebpfObjectPath: *ebpfObjectPath,
			modeFlag:       *modeFlag,
			interval:       *interval,
			retryDelay:     *retryDelay,
			timeout:        *installVerifyTimeout,
		}
		if runInstallVerifyCLI(verifyCfg) != 0 {
			logFatal("install_verify", "instalación abortada: ARXONT no confirmó registro con credencial primary ni primera ingesta", map[string]any{
				"hint": "revise mensajes [arxont] ERROR anteriores; el servicio quedó registrado pero no arrancado",
			})
		}
		if err := startArxontService(); err != nil {
			logFatal("service_install", err.Error(), nil)
		}
		return
	}

	if *uninstall {
		if err := uninstallArxontService(); err != nil {
			logFatal("service_uninstall", err.Error(), nil)
		}
		return
	}

	if p := strings.TrimSpace(*envFileFlag); p != "" {
		_ = os.Setenv("ARXONT_ENV_FILE", p)
	}
	apiKey, err := resolveAPIToken(*envFileFlag)
	if err != nil {
		logFatal("config", err.Error(), nil)
	}

	ingestURL, err := resolveIngestURL(*ingestURLFlag, *apiURLFlag)
	if err != nil || strings.TrimSpace(ingestURL) == "" {
		logFatal("config", "[ARXONT] ERROR: No se configuró la URL del backend. Usa --api-url o ARXONT_API_URL.", map[string]any{
			"resolve_error": errString(err),
			"hint":          "Use ARXONT_API_URL=https://host (se añade /api/ingest si falta la ruta) o --api-url",
		})
	}
	validateIngestURLOrExit(ingestURL, *allowInsecure)

	operationalMode := resolveAgentMode(*modeFlag)
	logAgentModeStartup(operationalMode)

	validateAgentVersionForServiceMode(service.Interactive())

	logInfo("startup", "agente ARXONT iniciando", map[string]any{
		"agent_version":   AgentVersion,
		"ingest_url_host": hostFromURL(ingestURL),
		"api_key_masked":  maskAPIKey(apiKey),
	})

	hardwareID, err := getOrCreateHardwareID()
	if err != nil {
		logFatal("identity", "no se pudo resolver hardware_id persistente", map[string]any{"error": err.Error()})
	}
	metaCtx, metaCancel := context.WithTimeout(context.Background(), 2*time.Second)
	cloudMeta := discoverCloudMetadata(metaCtx)
	metaCancel()
	if cloudMeta.Provider != "" {
		logInfo("cloud_metadata", "metadata cloud detectada (IMDS local)", map[string]any{
			"provider":      cloudMeta.Provider,
			"region":        cloudMeta.Region,
			"instance_type": cloudMeta.InstanceType,
		})
	}
	detectedVirt := detectVirtualization()
	if detectedVirt != VirtNone {
		logInfo("virtualization_detect", "entorno virtual detectado", map[string]any{
			"detected_virtualization": detectedVirt,
		})
	}

	run := func(ctx context.Context) error {
		instanceLock, lockErr := acquireInstanceLock()
		if lockErr != nil {
			return lockErr
		}
		defer instanceLock.Close()

		iv := *interval
		lowPowerOn := *lowPower || strings.TrimSpace(os.Getenv("ARXONT_LOW_POWER")) == "1"
		// Green IT + protección al backend: el ticker que dispara cada ciclo
		// de recolección no puede ser más agresivo que el piso configurado.
		// Antes solo se ajustaba `captureIntervalSeconds` (usado por el
		// colector); el ticker se construía con el valor crudo de --interval,
		// permitiendo p. ej. --interval=1s saturar el backend a 60 req/min/host.
		enforcedInterval := enforceMinimumAgentInterval(iv, lowPowerOn)
		cis := normalizeCaptureIntervalSeconds(enforcedInterval, lowPowerOn)
		return runAgentCore(ctx, agentRunConfig{
			interval:               enforcedInterval,
			captureIntervalSeconds: cis,
			ebpfObjectPath:         *ebpfObjectPath,
			operationalMode:        operationalMode,
			ingestURL:              ingestURL,
			tokenManager:           newAgentTokenManager(apiKey),
			hardwareID:             hardwareID,
			cloudMeta:              cloudMeta,
			detectedVirtualization: detectedVirt,
			retryDelay:             *retryDelay,
			lowPower:               lowPowerOn,
		})
	}

	if service.Interactive() {
		if err := run(context.Background()); err != nil && err != context.Canceled {
			if strings.Contains(err.Error(), "otra instancia del agente") {
				logFatal("instance_lock", err.Error(), nil)
			}
			logError("agent_exit", "agente terminó con error", map[string]any{"error": err.Error()})
		}
		return
	}

	if err := runUnderServiceManager(run); err != nil {
		logError("service", "fallo en modo servicio", map[string]any{"error": err.Error()})
	}
}

const (
	minCaptureIntervalSeconds = 5
	// minAgentInterval (Green IT + protección backend): el ticker del bucle
	// principal del agente no puede dispararse más rápido que cada 5 s. Es
	// el mismo piso que aplica el colector (minCaptureIntervalSeconds),
	// pero expresado como time.Duration para uso directo con time.Ticker.
	minAgentInterval = time.Duration(minCaptureIntervalSeconds) * time.Second
	// lowPowerMinAgentInterval: en modo bajo consumo el piso sube a 60 s
	// para minimizar despertares del CPU.
	lowPowerMinAgentInterval = 60 * time.Second
)

// enforceMinimumAgentInterval aplica el piso mínimo al --interval del
// agente y emite una advertencia visible si se ajustó. La función es
// idempotente: si el valor ya cumple el mínimo se devuelve sin cambios y sin
// log para no inundar journald en arranques sucesivos.
//
// Llamada desde runEntrypoint antes de construir agentRunConfig — el ticker
// del bucle principal usa este valor para evitar saturar el backend con
// --interval=1s o similares (no es Green IT y dispara rate-limit en ingest).
func enforceMinimumAgentInterval(iv time.Duration, lowPower bool) time.Duration {
	floor := minAgentInterval
	floorLabel := "5s"
	if lowPower {
		floor = lowPowerMinAgentInterval
		floorLabel = "60s"
	}
	if iv >= floor {
		return iv
	}
	logWarn("config", "--interval por debajo del mínimo permitido; ajustado al piso",
		map[string]any{
			"requested": iv.String(),
			"minimum":   floorLabel,
			"low_power": lowPower,
		})
	return floor
}

// normalizeCaptureIntervalSeconds aplica pisos Green IT: 5s en modo normal, 60s en low-power.
//
// Nota: enforceMinimumAgentInterval ya garantiza que `iv` cumple el piso de
// duración. Este helper sigue siendo defensivo (p. ej. tests de colector que
// no pasan por runEntrypoint) y comparte el mismo umbral.
func normalizeCaptureIntervalSeconds(iv time.Duration, lowPower bool) int {
	if lowPower {
		if iv < 60*time.Second {
			logInfo("low_power", "modo bajo consumo: intervalo mínimo 60s", nil)
			iv = 60 * time.Second
		}
	} else if secs := int(iv.Round(time.Second) / time.Second); secs < minCaptureIntervalSeconds {
		logWarn("config", "intervalo demasiado bajo, ajustando a mínimo", map[string]any{
			"requested": secs,
			"minimum":   minCaptureIntervalSeconds,
		})
		iv = time.Duration(minCaptureIntervalSeconds) * time.Second
	}
	cis := int(iv.Round(time.Second) / time.Second)
	if cis < 1 {
		cis = 1
	}
	return cis
}

type agentRunConfig struct {
	interval               time.Duration
	captureIntervalSeconds int
	ebpfObjectPath         string
	operationalMode        string
	ingestURL              string
	tokenManager           *agentTokenManager
	hardwareID             string
	cloudMeta              CloudMetadata
	detectedVirtualization string
	retryDelay             time.Duration
	lowPower               bool
}

func formatHostNotMonitoredLog(nextWait time.Duration, reason string) (string, map[string]any) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "desconocido"
	}
	rounded := nextWait.Round(time.Minute)
	if rounded < time.Minute {
		rounded = nextWait
	}
	msg := fmt.Sprintf("esperando %s antes de reintentar (reason: %s)", rounded, reason)
	return msg, map[string]any{
		"event":    "host_not_monitored",
		"reason":   reason,
		"retry_in": nextWait.String(),
		"msg":      msg,
	}
}

func runAgentCore(ctx context.Context, cfg agentRunConfig) error {
	var bufOpts bufferOptions
	if cfg.lowPower {
		bufOpts = bufferOptions{maxKeys: lowPowerBufferKeys, maxBytes: int64(lowPowerBufferBytes)}
		logInfo("low_power", "modo low-power: buffer reducido", map[string]any{
			"max_keys":     lowPowerBufferKeys,
			"max_bytes_mb": lowPowerBufferBytes / (1024 * 1024),
		})
	}
	buffer, err := newLocalBuffer(defaultBufferDBPath, bufOpts)
	if err != nil {
		return fmt.Errorf("buffer local: %w", err)
	}
	buffer.setKeyIdentity(cfg.hardwareID)
	defer func() {
		if closeErr := buffer.Close(); closeErr != nil {
			logWarn("buffer_close", "cierre de buffer local con error", map[string]any{"error": closeErr.Error()})
		}
	}()

	startupBufferPendingDrain(ctx, buffer, cfg.ingestURL, cfg.tokenManager)

	collector, err := NewCollector(cfg.ebpfObjectPath, cfg.captureIntervalSeconds, cfg.operationalMode)
	if err != nil {
		return fmt.Errorf("colector: %w", err)
	}
	logInfo("hardware", "registro de hardware detectado", map[string]any{
		"cpu_model": detectCPUModel(),
	})
	defer func() {
		if closeErr := collector.Close(); closeErr != nil {
			logWarn("collector_close", "cierre de colector con error", map[string]any{"error": closeErr.Error()})
		}
	}()
	registered := false
	if _, ok := loadAgentRegistrationState(cfg.hardwareID); ok {
		registered = true
		logInfo("host_register", "estado de registro cargado desde disco; se omite register hasta fallo de ingesta", map[string]any{
			"hardware_id": cfg.hardwareID,
		})
	}

	throttleMon := newAgentCPUThrottle()
	effectiveInterval := cfg.interval
	ticker := time.NewTicker(effectiveInterval)
	defer ticker.Stop()
	hbEvery := resolveSecurityHeartbeatInterval()
	hbTicker := time.NewTicker(hbEvery)
	defer hbTicker.Stop()
	hbSem := make(chan struct{}, 1)
	var netAccum securityHeartbeatNetAccum
	var latestMu sync.Mutex
	var latestSnap Snapshot
	var latestOk bool
	onIngestSuccess := func(s Snapshot) {
		latestMu.Lock()
		latestSnap = cloneSnapshotForHeartbeat(s)
		latestOk = true
		latestMu.Unlock()
	}

	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	notifyReady()
	checkConnectivity(ctx, cfg.ingestURL)
	startWatchdog(ctx)

	// Bloque C #16: watchdog portable Windows/macOS (timer interno).
	// En Linux con systemd es opt-in (no se duplica con la red de
	// seguridad externa). El primer ping se hace acá para evitar
	// falso positivo si el primer ciclo tarda > timeout.
	if portableWatchdogShouldAutoEnable() {
		enablePortableWatchdog()
		startPortableWatchdog(ctx)
	}

	// Autoupdate en modo servicio (intervalo/retardo vía ARXONT_AGENT_UPDATE_*; SIGUSR1 fuerza comprobación).
	go runAutoUpdater(ctx, cfg.ingestURL, AgentVersion)

	// Capa 1: inventario estructural (hashes) cada 10 min; Capa 2: micro-polling efímeros (Linux).
	startSecurityInventoryWorker(ctx, cfg.ingestURL, cfg.tokenManager, cfg.hardwareID)
	startEphemeralPoller(ctx)

	for {
		select {
		case <-ctx.Done():
			performAgentGracefulShutdown(collector, buffer, cfg)
			return nil
		case <-hbTicker.C:
			latestMu.Lock()
			snap := latestSnap
			ok := latestOk
			latestMu.Unlock()
			if !ok {
				continue
			}
			select {
			case hbSem <- struct{}{}:
				go func(snap Snapshot) {
					defer func() { <-hbSem }()
					defer func() {
						if r := recover(); r != nil {
							logError("security_heartbeat", "panic recuperado en goroutine de heartbeat",
								map[string]any{"panic": r})
						}
					}()
					select {
					case <-ctx.Done():
						return
					default:
					}
					hbCtx, cancel := context.WithTimeout(ctx, securityHeartbeatHTTPTimeout+2*time.Second)
					defer cancel()
					statusCode, err := sendSecurityHeartbeat(hbCtx, cfg.ingestURL, cfg.tokenManager.currentToken(), snap, &netAccum)
					if err != nil && statusCode == 401 {
						if okRefresh, refreshErr := maybeRefreshAgentToken(hbCtx, cfg.ingestURL, cfg.tokenManager, snap.HardwareID); refreshErr != nil {
							logWarn("auth_refresh", "refresh token falló tras 401 en heartbeat", map[string]any{"error": refreshErr.Error()})
						} else if okRefresh {
							_, err = sendSecurityHeartbeat(hbCtx, cfg.ingestURL, cfg.tokenManager.currentToken(), snap, &netAccum)
						}
					}
					if err != nil {
						logDebug("security_heartbeat", "heartbeat omitido (best-effort)", map[string]any{"error": err.Error()})
					}
				}(snap)
			default:
				logDebug("security_heartbeat", "heartbeat anterior en vuelo, tick omitido", nil)
			}
		case <-ticker.C:
			result := runCollectionCycle(ctx, collector, buffer, cfg.ingestURL, cfg.tokenManager, cfg.hardwareID, cfg.cloudMeta, cfg.detectedVirtualization, &registered, cfg.retryDelay, onIngestSuccess)
			if result.Err != nil {
				if errors.Is(result.Err, context.Canceled) {
					performAgentGracefulShutdown(collector, buffer, cfg)
					return nil
				}
				logWarn("collection_cycle", "ciclo de recolección finalizó con error", map[string]any{"error": result.Err.Error()})
			}
			// Si el host está pausado o rechazado por límite, cambiar el intervalo del ticker
			nextInterval := cfg.interval
			if result.HostPaused {
				nextInterval = result.NextRetryWait
				if nextInterval <= 0 {
					nextInterval = 10 * time.Minute
				}
				msg, fields := formatHostNotMonitoredLog(nextInterval, result.Reason)
				fields["new_interval"] = nextInterval.String()
				logInfo("ticker_adjustment", "host sin monitoreo activo: "+msg, fields)
			} else if result.HostLimitReached {
				nextInterval = result.NextRetryWait
				if nextInterval <= 0 {
					nextInterval = 30 * time.Minute
				}
				reason := strings.TrimSpace(result.Reason)
				if reason == "" {
					reason = "host_limit_reached"
				}
				msg, fields := formatHostNotMonitoredLog(nextInterval, reason)
				fields["new_interval"] = nextInterval.String()
				logInfo("ticker_adjustment", "host sin monitoreo activo: "+msg, fields)
			} else if result.Decommissioned {
				nextInterval = result.NextRetryWait
				if nextInterval <= 0 {
					nextInterval = agentDecommissionRetryDefault
				}
				logInfo("ticker_adjustment", "host archivado en ARXONT; agente en standby remoto", map[string]any{
					"new_interval": nextInterval.String(),
					"reason":       strings.TrimSpace(result.Reason),
				})
			} else if result.NextRetryWait > 0 && !result.HostPaused && !result.HostLimitReached && !result.Decommissioned {
				nextInterval = result.NextRetryWait
				logInfo("ticker_adjustment", "cambiando intervalo tras backoff de registro", map[string]any{"new_interval": nextInterval.String()})
			} else {
				// Ajustar basándose en CPU throttle
				nextInt, warnKey := throttleMon.adjustIntervalAfterTick(ctx, cfg.interval)
				if nextInt != effectiveInterval {
					nextInterval = nextInt
					switch warnKey {
					case "throttle_activo":
						logWarn("cpu_throttle", "consumo CPU del propio agente >2% sostenido 1m; se duplica el intervalo de muestreo",
							cpuThrottleLogFields(effectiveInterval, nextInt))
					case "throttle_restaurado":
						logWarn("cpu_throttle", "consumo del agente normalizado; se restaura el intervalo de muestreo configurado",
							cpuThrottleLogFields(effectiveInterval, nextInt))
					}
				}
			}
			if nextInterval != effectiveInterval {
				effectiveInterval = nextInterval
				ticker.Reset(effectiveInterval)
			}
		}
	}
}

// performAgentGracefulShutdown envía un snapshot final y drena el buffer local.
// Se invoca tanto en SIGTERM/SIGINT como si el contexto se cancela durante un ciclo de recolección.
func performAgentGracefulShutdown(collector Collector, buffer *localBuffer, cfg agentRunConfig) {
	defer func() {
		if r := recover(); r != nil {
			logError("shutdown_panic", "panic recuperado durante apagado del agente", map[string]any{"panic": fmt.Sprint(r)})
		}
	}()

	logInfo("shutdown", "señal de apagado recibida, enviando último snapshot", nil)
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer flushCancel()

	finalSnapshot, collectErr := collector.Collect()
	if collectErr != nil {
		logWarn("shutdown_collect", "no se pudo recolectar snapshot final", map[string]any{"error": collectErr.Error()})
		return
	}
	finalSnapshot.UUID = uuid.NewString()
	finalSnapshot.AgentVersion = AgentVersion
	finalSnapshot.AgentSHA256 = agentExecutableSHA256()
	finalSnapshot.Status = "shutdown_planned"
	finalSnapshot.HardwareID = cfg.hardwareID
	applyCloudMetadataToSnapshot(&finalSnapshot, cfg.cloudMeta)
	finalSnapshot.DetectedVirtualization = cfg.detectedVirtualization
	statusCode, ingestRes, sendErr := sendSnapshot(flushCtx, cfg.ingestURL, cfg.tokenManager.currentToken(), finalSnapshot)
	if sendErr != nil {
		logError("ingest_shutdown", "ingesta final falló", map[string]any{
			"uuid": finalSnapshot.UUID, "http_status": statusCode, "error": sendErr.Error(),
		})
		if enqueueErr := buffer.enqueue(finalSnapshot); enqueueErr != nil {
			logError("buffer_shutdown", "no se pudo persistir snapshot final", map[string]any{"error": enqueueErr.Error()})
		}
	} else if ingestRes != nil && ingestRes.Status == "dropped" {
		reason := strings.TrimSpace(ingestRes.Reason)
		logWarn("ingest_shutdown_dropped", "[ARXONT] Ingesta final descartada por el backend en apagado", map[string]any{
			"uuid": finalSnapshot.UUID, "reason": reason,
		})
		if enqueueErr := buffer.enqueue(finalSnapshot); enqueueErr != nil {
			logError("buffer_shutdown", "no se pudo persistir snapshot final tras dropped", map[string]any{"error": enqueueErr.Error()})
		}
	} else {
		logIngestSuccess("ingest_shutdown", finalSnapshot, statusCode, ingestRes)
		if drainErr := drainBufferWithBatch(flushCtx, buffer, cfg.ingestURL, cfg.tokenManager); drainErr != nil {
			logWarn("buffer_drain_shutdown", "drenado incompleto en cierre", map[string]any{"error": drainErr.Error()})
		}
	}
	logInfo("shutdown", "agente detenido limpiamente", nil)
}

// drainBufferWithBatch invoca `buffer.drainBatched` con los closures de envío
// estándar — batch (gzip) primero, fallback a individual si el backend no
// soporta el endpoint. Centralizado aquí para que los 3 call-sites (shutdown,
// ciclo principal y startupBufferPendingDrain) usen idéntica política.
func drainBufferWithBatch(ctx context.Context, buf *localBuffer, ingestURL string, tokenMgr *agentTokenManager) error {
	return buf.drainBatched(
		ctx,
		func(payloads [][]byte) ([]ingestBatchResultItem, error) {
			return sendBatchForDrain(ctx, ingestURL, tokenMgr.currentToken(), payloads)
		},
		func(payload []byte) error {
			return sendPayloadForDrain(ctx, ingestURL, tokenMgr.currentToken(), payload, ingestRequestIDFromJSON(payload))
		},
	)
}

func logIngestSuccess(event string, snap Snapshot, httpStatus int, res *ingestAPIResult) {
	fields := map[string]any{
		"uuid":             snap.UUID,
		"http_status":      httpStatus,
		"cpu_usage_pct":    snap.CPUUsagePercent,
		"ram_used_bytes":   snap.RAMUsedBytes,
		"ram_total_bytes":  snap.RAMTotalBytes,
		"process_count":    len(snap.ProcessesList),
		"ley1931_pipeline": "carbon_grams (jerarquía RAPL → TDP snapshot → CPU%) y projected_monthly_savings.kg_co2 en backend post-ingest; ACK puede incluir carbon_calculation_method; hidden_activity_detected en agregación",
	}
	if res != nil {
		fields["ingest_status"] = res.Status
		fields["snapshot_id"] = res.SnapshotID
		fields["inserted"] = res.Inserted
		if res.Reason != "" {
			fields["ingest_reason"] = res.Reason
		}
	}
	logInfo(event, "ingesta aceptada", fields)
}

// collectionCycleResult encapsula información de retorno del ciclo de recolección,
// incluyendo si el host fue pausado o rechazado por límite de plan.
type collectionCycleResult struct {
	Err              error
	NextRetryWait    time.Duration // 0 = usar retryDelay por defecto; > 0 = usar este intervalo
	Reason           string        // reason del backend en ingest dropped (p. ej. host_excedente)
	HostPaused       bool          // True si el backend respondió host_paused
	HostLimitReached bool          // True si el backend respondió host_limit_reached
	Decommissioned   bool          // True si el host está archivado (standby remoto)
	IngestAccepted    bool          // True si el backend persistió al menos un snapshot en este ciclo
	RegisterOK        bool          // True si el registro de host en este ciclo fue exitoso
	RegisterKind      string        // "new" | "existing" tras registro en este ciclo
	SupersededHostIDs []int64       // legacy archivables detectados tras registro cloud nuevo
}

func runCollectionCycle(ctx context.Context, collector Collector, buffer *localBuffer, ingestURL string, tokenMgr *agentTokenManager, hardwareID string, cloudMeta CloudMetadata, detectedVirtualization string, registered *bool, retryDelay time.Duration, onIngestSuccess func(Snapshot)) collectionCycleResult {
	beginCollectionCycle()
	defer endCollectionCycle()
	pingPortableWatchdog()
	var panicRecovered bool
	defer func() {
		if r := recover(); r != nil {
			logError("collection_panic", "panic recuperado en ciclo de recolección", map[string]any{"panic": fmt.Sprint(r)})
			panicRecovered = true
		}
	}()

	// Bloque F #19: detectar saltos del wall-clock respecto al monótono
	// para correlacionar huecos en el panel con eventos NTP/virtualización.
	if delta, jumped := globalClockSkewDetector.Tick(); jumped {
		logWarn("clock_skew_detected",
			"salto detectado del wall-clock respecto al reloj monótono",
			map[string]any{
				"delta_seconds":     delta.Seconds(),
				"threshold_seconds": clockSkewThreshold.Seconds(),
				"hint":              "correlacionar con journalctl -u systemd-timesyncd o eventos de migración de VM",
				"total_skews":       globalClockSkewDetector.Stats(),
			})
	}

	if st, ok := loadAgentDecommissionState(hardwareID); ok {
		return collectionCycleResult{
			Decommissioned: true,
			NextRetryWait:  decommissionRetryDuration(st.RetryAfter),
		}
	}

	snapshot, collectErr := collector.Collect()
	pingPortableWatchdog()
	if panicRecovered {
		return collectionCycleResult{Err: ErrPanicRecovered}
	}
	if collectErr != nil {
		logWarn("collect", "error recolectando métricas", map[string]any{"error": collectErr.Error()})
		pingPortableWatchdog()
		if !waitOrDone(ctx, retryDelay) {
			return collectionCycleResult{Err: context.Canceled}
		}
		return collectionCycleResult{Err: collectErr}
	}
	snapshot.AgentVersion = AgentVersion
	snapshot.AgentSHA256 = agentExecutableSHA256()
	snapshot.UUID = uuid.NewString()
	snapshot.Status = "running"
	snapshot.HardwareID = hardwareID
	applyCloudMetadataToSnapshot(&snapshot, cloudMeta)
	snapshot.DetectedVirtualization = detectedVirtualization
	if err := validateCollectedPayload(&snapshot); err != nil {
		logWarn("collector", "payload inválido, descartando", map[string]any{"err": err.Error()})
		return collectionCycleResult{Err: err}
	}

	registerOKThisCycle := false
	var registerKindThisCycle string
	var supersededThisCycle []int64
	if registered != nil && !*registered {
		reg := registerHost(ctx, ingestURL, tokenMgr.currentToken(), snapshot)
		if reg.Err != nil {
			var decomErr *registerDecommissionError
			if errors.As(reg.Err, &decomErr) {
				if registered != nil {
					*registered = true
				}
				if saveErr := saveAgentRegistrationState(hardwareID, decomErr.hostID); saveErr != nil {
					logWarn("decommission_state", "re-register archivado sin persistir registration.json", map[string]any{
						"hardware_id": hardwareID, "error": saveErr.Error(),
					})
				}
				wait := applyRemoteDecommission(hardwareID, decomErr.hostID, int(decomErr.retryAfter.Seconds()))
				return collectionCycleResult{Decommissioned: true, NextRetryWait: wait}
			}
			if reg.StatusCode == http.StatusUnauthorized {
				logWarn("host_register", "registro rechazado (401); backoff exponencial", map[string]any{
					"hardware_id": hardwareID, "backoff": nextRegister401Backoff().String(),
				})
				return collectionCycleResult{NextRetryWait: nextRegister401Backoff()}
			}
			if reg.StatusCode == http.StatusPaymentRequired {
				nextWait := 30 * time.Minute
				logWarn("payment_required", "[ARXONT] Plan no cubre este host — reintentando en 30 min", map[string]any{
					"hardware_id": hardwareID, "http_status": reg.StatusCode,
				})
				return collectionCycleResult{
					HostLimitReached: true,
					NextRetryWait:    nextWait,
				}
			}
			if errors.Is(reg.Err, errRegisterHostLimitReached) {
				nextWait := 30 * time.Minute
				logWarn("host_limit_reached", "[ARXONT] Límite de hosts del plan alcanzado. Accede al dashboard para gestionar tus hosts.", map[string]any{
					"hardware_id": hardwareID, "http_status": reg.StatusCode,
				})
				return collectionCycleResult{
					HostLimitReached: true,
					NextRetryWait:    nextWait,
				}
			}
			if reg.StatusCode == http.StatusTooManyRequests {
				wait := coalesceRetryWait(registerRateLimitBackoff, retryAfterFromError(reg.Err))
				logWarn("host_register", "registro limitado por el backend (429); se reintentará tras backoff", map[string]any{
					"hardware_id": hardwareID, "http_status": reg.StatusCode, "backoff": wait.String(),
				})
				return collectionCycleResult{NextRetryWait: wait}
			}
			logError("host_register", "registro de host falló", map[string]any{
				"hardware_id": hardwareID, "http_status": reg.StatusCode, "error": reg.Err.Error(),
			})
			if !waitOrDone(ctx, retryDelay) {
				return collectionCycleResult{Err: context.Canceled}
			}
			return collectionCycleResult{}
		}
		if strings.TrimSpace(reg.OrgAPIKey) != "" {
			if updateErr := tokenMgr.setTokenAndPersist(reg.OrgAPIKey); updateErr != nil {
				logWarn("auth_token", "registro devolvió token permanente pero no se pudo persistir", map[string]any{
					"error": updateErr.Error(),
				})
			} else {
				slog.Info("credencial permanente recibida y guardada tras registro", "cred_masked", maskAPIKey(reg.OrgAPIKey))
			}
		}
		if saveErr := saveAgentRegistrationState(hardwareID, reg.HostID); saveErr != nil {
			logWarn("host_register", "no se pudo persistir estado de registro en disco", map[string]any{
				"hardware_id": hardwareID, "error": saveErr.Error(),
			})
		}
		*registered = true
		registerOKThisCycle = true
		registerKindThisCycle = reg.RegisterKind
		supersededThisCycle = reg.SupersededHostIDs
		resetRegister401Backoff()
		regLogFields := map[string]any{"hardware_id": hardwareID, "host_id": reg.HostID, "register_kind": reg.RegisterKind}
		if len(reg.SupersededHostIDs) > 0 {
			regLogFields["superseded_host_ids"] = reg.SupersededHostIDs
		}
		if reg.RegisterKind == "existing" {
			logInfo("host_register", "re-registro idempotente (host ya existía en ARXONT)", regLogFields)
		} else {
			logInfo("host_register", "host registrado correctamente", regLogFields)
		}
	}
	statusCode, ingestRes, sendErr := sendSnapshot(ctx, ingestURL, tokenMgr.currentToken(), snapshot)
	if sendErr != nil && statusCode == 401 {
		refreshed := false
		if ok, refreshErr := maybeRefreshAgentToken(ctx, ingestURL, tokenMgr, snapshot.HardwareID); refreshErr != nil {
			logWarn("auth_refresh", "refresh token falló tras 401 en ingest", map[string]any{"error": refreshErr.Error()})
		} else if ok {
			refreshed = true
			statusCode, ingestRes, sendErr = sendSnapshot(ctx, ingestURL, tokenMgr.currentToken(), snapshot)
		}
		if sendErr != nil && statusCode == 401 && !refreshed {
			if ok, reregErr := tryReregisterForPrimaryToken(ctx, ingestURL, tokenMgr, hardwareID, registered, snapshot); reregErr != nil {
				logWarn("auth_reregister", "re-register tras 401 falló", map[string]any{"error": reregErr.Error()})
			} else if ok {
				statusCode, ingestRes, sendErr = sendSnapshot(ctx, ingestURL, tokenMgr.currentToken(), snapshot)
			}
		}
	}
	if sendErr != nil {
		if statusCode == http.StatusTooManyRequests {
			wait := coalesceRetryWait(ingestRateLimitBackoff, retryAfterFromError(sendErr))
			logWarn("ingest_rate_limited", "ingesta limitada por el backend; espera antes del siguiente ciclo", map[string]any{
				"uuid": snapshot.UUID, "backoff": wait.String(),
			})
			if enqueueErr := buffer.enqueue(snapshot); enqueueErr != nil {
				logError("buffer_enqueue", "no se pudo persistir snapshot tras 429", map[string]any{"error": enqueueErr.Error()})
			}
			return collectionCycleResult{NextRetryWait: wait}
		}
		if statusCode == http.StatusPaymentRequired {
			nextWait := 30 * time.Minute
			logWarn("payment_required", "[ARXONT] Plan no cubre este host — reintentando en 30 min", map[string]any{
				"uuid": snapshot.UUID, "http_status": statusCode,
			})
			return collectionCycleResult{
				HostLimitReached: true,
				NextRetryWait:    nextWait,
				Reason:           "host_limit_reached",
			}
		}
		logError("ingest", "ingesta falló tras reintentos HTTP", map[string]any{
			"uuid": snapshot.UUID, "http_status": statusCode, "error": sendErr.Error(),
		})
		if enqueueErr := buffer.enqueue(snapshot); enqueueErr != nil {
			logError("buffer_enqueue", "no se pudo persistir snapshot", map[string]any{"error": enqueueErr.Error()})
		}
		logInfo("ingest_backoff", "espera local antes del siguiente ciclo", map[string]any{"retry_delay": retryDelay.String()})
		if !waitOrDone(ctx, retryDelay) {
			return collectionCycleResult{Err: context.Canceled}
		}
	} else {
		if panicRecovered {
			return collectionCycleResult{Err: ErrPanicRecovered}
		}
		if ingestRes != nil && ingestRes.Status == "dropped" {
			reason := strings.TrimSpace(ingestRes.Reason)
			var waitDuration time.Duration
			var logEvent, logMsg string
			hostPaused := false
			switch reason {
			case "host_excedente":
				waitDuration = 30 * time.Minute
				logEvent = "host_excedente"
				logMsg = "[ARXONT] Host excedente del plan — haz upgrade o archiva un host activo. Reintentando en 30 minutos..."
			case "trial_vencido":
				waitDuration = 60 * time.Minute
				logEvent = "trial_vencido"
				logMsg = "[ARXONT] Periodo de prueba vencido. Reintentando en 1 hora..."
				hostPaused = true
			case "org_suspendida":
				waitDuration = 2 * time.Hour
				logEvent = "org_suspendida"
				logMsg = "[ARXONT] Organización suspendida por ARXONT. Reintentando en 2 horas..."
				hostPaused = true
			case "host_archivado", "host_archived":
				if ingestRes != nil && isAgentDecommissionPolicy(ingestRes.AgentPolicy) {
					wait := applyRemoteDecommission(hardwareID, ingestRes.HostID, ingestRes.RetryAfterSec)
					return collectionCycleResult{Decommissioned: true, NextRetryWait: wait, Reason: reason}
				}
				waitDuration = 2 * time.Hour
				logEvent = "host_archivado"
				logMsg = "[ARXONT] Host archivado en el backend. Reintentando en 2 horas..."
			case "host_pausado_sistema":
				waitDuration = 60 * time.Minute
				logEvent = "host_pausado_sistema"
				logMsg = "[ARXONT] Host pausado por el sistema. Reintentando en 1 hora..."
				hostPaused = true
			case "host_paused":
				waitDuration = 60 * time.Minute
				logEvent = "host_paused"
				logMsg = "[ARXONT] Host pausado (motivo legacy). Reintentando en 1 hora..."
				hostPaused = true
			case "host_limit_reached":
				logWarn("host_limit_reached", "[ARXONT] Límite de hosts del plan alcanzado. Accede al dashboard para gestionar tus hosts.", map[string]any{
					"uuid": snapshot.UUID,
				})
				return collectionCycleResult{
					HostLimitReached: true,
					NextRetryWait:    30 * time.Minute,
					Reason:           "host_limit_reached",
				}
			case "identity_clone_conflict":
				waitDuration = 30 * time.Minute
				logEvent = "identity_clone_conflict"
				logMsg = "[ARXONT] Esta máquina comparte la identidad del agente con otra en ejecución (típico de clon de disco). ARXONT solo acepta telemetría de una. En la copia clonada: desinstale el agente o regenere machine-id y vuelva a registrar. Reintentando en 30 minutos..."
			case "quota_host_exceeded":
				// Este host superó su cuota de 17,280 snapshots/24h.
				// Equivale a enviar más rápido de cada 5 segundos.
				// Esperar hasta que la ventana rolling se libere.
				logWarn("quota_host_exceeded", "[ARXONT] Cuota de host excedida (17,280/24h), esperando 5 minutos", map[string]any{
					"uuid": snapshot.UUID,
				})
				return collectionCycleResult{NextRetryWait: 5 * time.Minute}
			case "quota_exceeded":
				logWarn("quota_exceeded", "[ARXONT] Cuota diaria de ingesta superada. Reintentando en 5 minutos...", map[string]any{
					"uuid": snapshot.UUID,
				})
				return collectionCycleResult{NextRetryWait: 5 * time.Minute}
			default:
				logWarn("ingest_dropped", "[ARXONT] Ingesta descartada por el backend", map[string]any{
					"uuid": snapshot.UUID, "reason": reason,
				})
				return collectionCycleResult{NextRetryWait: retryDelay}
			}
			if waitDuration > 0 {
				fields := map[string]any{"uuid": snapshot.UUID, "reason": reason}
				if hostPaused {
					logWarn(logEvent, logMsg, fields)
				} else {
					logInfo(logEvent, logMsg, fields)
				}
				return collectionCycleResult{
					HostPaused:    hostPaused,
					NextRetryWait: waitDuration,
					Reason:        reason,
				}
			}
		}
		logIngestSuccess("ingest", snapshot, statusCode, ingestRes)
		logFirstIngestAcceptedOnce(hardwareID, statusCode)
		pingPortableWatchdog()
		if drainErr := drainBufferWithBatch(ctx, buffer, ingestURL, tokenMgr); drainErr != nil {
			logWarn("buffer_drain", "drenado de buffer local incompleto", map[string]any{"error": drainErr.Error()})
		}
		if lost := buffer.takePendingOverflowLost(); lost > 0 {
			sendBufferOverflowNotice(ctx, ingestURL, tokenMgr.currentToken(), snapshot, lost)
		}
		flushPendingInventories(ctx, ingestURL, tokenMgr, hardwareID)
		if onIngestSuccess != nil {
			onIngestSuccess(snapshot)
		}
		markAutoupdateHealthyAfterCycle()
		_ = clearAgentDecommissionState()

		// Bloque C #16 + #21: pingar watchdog portable y persistir snapshot
		// de salud local (ambos best-effort). El ping va PRIMERO para
		// que el watchdog se entere del progreso aunque la escritura
		// del marker tarde más en FS lentos.
		pingPortableWatchdog()
		recordIngestSuccess(statusCode, time.Now().UTC())
		writeHealthMarkerBestEffortFromCycle(buffer, hardwareID, registered != nil && *registered)

		return collectionCycleResult{
			IngestAccepted:    true,
			RegisterOK:        registerOKThisCycle,
			RegisterKind:      registerKindThisCycle,
			SupersededHostIDs: supersededThisCycle,
		}
	}
	// Path de fallo (sendErr != nil sin path "dropped"): registramos el
	// estado actual también, para que el marker refleje "estoy vivo,
	// pero la ingesta no está confirmando".
	if sendErr != nil {
		recordIngestFailure(statusCode, sendErr.Error())
		pingPortableWatchdog()
		writeHealthMarkerBestEffortFromCycle(buffer, hardwareID, registered != nil && *registered)
	}
	return collectionCycleResult{}
}

// writeHealthMarkerBestEffortFromCycle construye el snapshot derivado
// del estado del ciclo (sin asumir campos del Snapshot que no existen).
// El campo OperationalMode se resuelve vía resolveAgentMode("") para
// reflejar la configuración runtime, no del snapshot remoto.
func writeHealthMarkerBestEffortFromCycle(buffer *localBuffer, hardwareID string, registered bool) {
	okAt, status, errMsg := snapshotHealthState()
	bufferEntries, _ := buffer.pendingCountAndApproxBytes()
	bufferPath, bufferMode := buffer.bufferLogContext()
	writeHealthMarkerBestEffort(healthMarkerSnapshot{
		AgentVersion:     AgentVersion,
		WroteAt:          time.Now().UTC(),
		LastIngestOKAt:   okAt,
		LastIngestStatus: status,
		LastIngestError:  errMsg,
		LastCycleAt:      time.Now().UTC(),
		BufferEntries:    bufferEntries,
		BufferMode:       bufferMode,
		BufferPath:       bufferPath,
		OperationalMode:  resolveAgentMode(""),
		Registered:       registered,
		HardwareID:       hardwareID,
	})
}

// startupBufferPendingDrain intenta vaciar el buffer persistente antes del primer tick
// de recolección (reinicio con datos pendientes).
func startupBufferPendingDrain(ctx context.Context, buf *localBuffer, ingestURL string, tokenMgr *agentTokenManager) {
	n, approx := buf.pendingCountAndApproxBytes()
	if n == 0 {
		return
	}
	path, mode := buf.bufferLogContext()
	logInfo("buffer_startup_pending", "buffer pendiente al arrancar", bufferLogFields(path, mode, map[string]any{
		"snapshots": n,
		"bytes":     approx,
	}))
	_ = drainBufferWithBatch(ctx, buf, ingestURL, tokenMgr)
}

func waitOrDone(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// validateIngestURLOrExit aplica allowlist estricta (solo https; http solo con
// --allow-insecure), exige host y esquema válidos. Termina el proceso con log.Fatal
// e instrucciones operativas si la política no se cumple.
func validateIngestURLOrExit(raw string, allowInsecure bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		logFatal("config", "URL de ingesta vacía", map[string]any{
			"hint": "defina --api-url, ARXONT_API_URL o ARXONT_INGEST_URL con URL absoluta, p. ej. https://api.midominio.com/api/ingest",
		})
	}
	u, err := url.Parse(raw)
	if err != nil {
		logFatal("config", "URL de ingesta malformada", map[string]any{"error": err.Error()})
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme == "" {
		logFatal("config", "URL de ingesta sin esquema", map[string]any{"value": raw})
	}
	switch scheme {
	case "https":
	case "http":
		if !allowInsecure {
			logFatal("config", "http:// no permitido sin --allow-insecure", map[string]any{"hint": "use https:// en producción"})
		}
	default:
		logFatal("config", "esquema de URL no permitido", map[string]any{"scheme": u.Scheme, "value": raw})
	}
	if strings.TrimSpace(u.Host) == "" {
		logFatal("config", "URL de ingesta sin host", map[string]any{"value": raw})
	}
}

func hostFromURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return u.Host
}

func detectCPUModel() string {
	info, err := cpu.Info()
	if err != nil || len(info) == 0 {
		return "[unknown]"
	}
	model := strings.TrimSpace(info[0].ModelName)
	if model == "" {
		return "[unknown]"
	}
	return model
}

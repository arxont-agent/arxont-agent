// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2024 ARXONT
//
// install_verify.go — modo --install-verify para instaladores: no declara éxito
// hasta que ARXONT persista la primera métrica (no basta con el registro de host).
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	installVerifyMinTimeout = 30 * time.Second
	installVerifyMaxTimeout = 10 * time.Minute
)

type installVerifyCLIConfig struct {
	envFileFlag    string
	apiURLFlag     string
	ingestURLFlag  string
	allowInsecure  bool
	ebpfObjectPath string
	modeFlag       string
	interval       time.Duration
	retryDelay     time.Duration
	timeout        time.Duration
}

// runInstallVerifyCLI ejecuta ciclos de registro+ingesta hasta la primera aceptada o timeout.
// Código de salida 0 = ARXONT confirmó métrica; 1 = fallo (mensaje en stderr para el operador).
func runInstallVerifyCLI(cfg installVerifyCLIConfig) int {
	timeout := cfg.timeout
	if timeout < installVerifyMinTimeout {
		timeout = installVerifyMinTimeout
	}
	if timeout > installVerifyMaxTimeout {
		timeout = installVerifyMaxTimeout
	}

	apiKey, err := resolveAPIToken(cfg.envFileFlag)
	if err != nil {
		installVerifyPrintError("configuración incompleta: " + err.Error())
		installVerifyPrintHint("Defina ARXONT_TOKEN y ARXONT_API_URL en el archivo env o variables de entorno.")
		return 1
	}
	ingestURL, err := resolveIngestURL(cfg.ingestURLFlag, cfg.apiURLFlag)
	if err != nil || strings.TrimSpace(ingestURL) == "" {
		installVerifyPrintError("no se configuró la URL del backend (ARXONT_API_URL o --api-url).")
		return 1
	}
	validateIngestURLOrExit(ingestURL, cfg.allowInsecure)

	hardwareID, err := getOrCreateHardwareID()
	if err != nil {
		installVerifyPrintError("no se pudo obtener hardware_id: " + err.Error())
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	iv := cfg.interval
	if iv < 2*time.Second {
		iv = 2 * time.Second
	}
	cis := int(iv.Round(time.Second) / time.Second)
	if cis < 1 {
		cis = 1
	}

	installVerifyPrintInfo(fmt.Sprintf("Verificando con ARXONT (hasta %s): registro + primera métrica…", timeout.Round(time.Second)))

	buffer, err := newLocalBuffer(defaultBufferDBPath)
	if err != nil {
		installVerifyPrintError("buffer local: " + err.Error())
		return 1
	}
	buffer.setKeyIdentity(hardwareID)
	defer func() { _ = buffer.Close() }()

	collector, err := NewCollector(cfg.ebpfObjectPath, cis, resolveAgentMode(cfg.modeFlag))
	if err != nil {
		installVerifyPrintError("recolector: " + err.Error())
		return 1
	}
	defer func() {
		if c, ok := collector.(interface{ Close() error }); ok {
			_ = c.Close()
		}
	}()

	registered := false
	if _, ok := loadAgentRegistrationState(hardwareID); ok {
		registered = true
	}

	tokenMgr := newAgentTokenManager(apiKey)
	initialToken := tokenMgr.currentToken()
	retryDelay := cfg.retryDelay
	if retryDelay < 2*time.Second {
		retryDelay = 2 * time.Second
	}

	var lastHint string
	for attempt := 1; ; attempt++ {
		if ctx.Err() != nil {
			if lastHint == "" {
				lastHint = "tiempo de espera agotado sin recibir confirmación de métricas en ARXONT."
			}
			installVerifyPrintError(lastHint)
			installVerifyPrintFailureActions(ingestURL, hardwareID, registered)
			return 1
		}

		result := runCollectionCycle(ctx, collector, buffer, ingestURL, tokenMgr, hardwareID, CloudMetadata{}, VirtNone, &registered, retryDelay, nil)
		if result.RegisterOK {
			if result.RegisterKind == "existing" {
				installVerifyPrintInfo("Este host ya estaba registrado en ARXONT (re-registro idempotente).")
			}
			if len(result.SupersededHostIDs) > 0 {
				installVerifyPrintHint(fmt.Sprintf(
					"Se detectaron %d registro(s) legacy con el mismo hostname; revise duplicados en el panel admin.",
					len(result.SupersededHostIDs),
				))
			}
		}
		if result.IngestAccepted {
			installVerifyPrintOK(hardwareID, ingestURL)
			return 0
		}

		lastHint = installVerifyHintFromResult(result, registered)

		if result.Decommissioned {
			installVerifyPrintError("el host está archivado en ARXONT; no se aceptan métricas.")
			installVerifyPrintHint("Reactive el host en el panel o desinstale el agente en este servidor.")
			return 1
		}
		if result.RegisterOK && tokenMgr.currentToken() == initialToken {
			installVerifyPrintError("el registro no devolvió credencial permanente (org_api_key).")
			installVerifyPrintHint("Revise que el token de enrolamiento sea válido y que el host no esté archivado en el panel.")
			return 1
		}
		if result.HostLimitReached {
			installVerifyPrintError(lastHint)
			installVerifyPrintHint("En el panel ARXONT: active hosts en pausa o amplíe el plan, luego vuelva a ejecutar el instalador.")
			return 1
		}
		if result.HostPaused {
			installVerifyPrintError(lastHint)
			installVerifyPrintHint("En el panel ARXONT: reactive el host (estado running) y vuelva a instalar o ejecute --install-verify.")
			return 1
		}
		if result.Err != nil && !errors.Is(result.Err, context.Canceled) {
			lastHint = result.Err.Error()
		}

		wait := retryDelay
		if result.NextRetryWait > 0 {
			wait = result.NextRetryWait
		}
		if wait > 30*time.Second {
			wait = 30 * time.Second
		}
		installVerifyPrintInfo(fmt.Sprintf("Intento %d: %s (reintento en %s)", attempt, lastHint, wait.Round(time.Second)))
		if !waitOrDone(ctx, wait) {
			continue
		}
	}
}

func installVerifyHintFromResult(result collectionCycleResult, registered bool) string {
	switch {
	case result.HostLimitReached:
		return "límite de hosts del plan alcanzado en ARXONT."
	case result.HostPaused:
		return "el host está pausado en ARXONT; no se aceptan métricas."
	case result.Decommissioned:
		return "el host está archivado en ARXONT (standby remoto)."
	case result.RegisterOK && result.RegisterKind == "existing":
		return "re-registro idempotente: el host ya existía en ARXONT; esperando primera ingesta."
	case result.RegisterOK:
		return "el host se registró en ARXONT pero la primera ingesta aún no fue aceptada."
	case !registered:
		return "aún no se pudo registrar el host en ARXONT (revise token y URL del backend)."
	default:
		return "esperando primera ingesta aceptada por ARXONT."
	}
}

func installVerifyPrintInfo(msg string) {
	_, _ = fmt.Fprintf(os.Stderr, "[arxont] %s\n", msg)
}

func installVerifyPrintError(msg string) {
	_, _ = fmt.Fprintf(os.Stderr, "[arxont] ERROR: %s\n", msg)
}

func installVerifyPrintHint(msg string) {
	_, _ = fmt.Fprintf(os.Stderr, "[arxont] → %s\n", msg)
}

func installVerifyPrintOK(hardwareID, ingestURL string) {
	_, _ = fmt.Fprintf(os.Stderr, "[arxont] OK: ARXONT recibió la primera métrica. Instalación verificada.\n")
	_, _ = fmt.Fprintf(os.Stderr, "[arxont]   hardware_id=%s\n", hardwareID)
	_, _ = fmt.Fprintf(os.Stderr, "[arxont]   ingest=%s\n", hostFromURL(ingestURL))
}

func installVerifyPrintFailureActions(ingestURL, hardwareID string, registered bool) {
	installVerifyPrintHint("Compruebe conectividad HTTPS saliente hacia " + hostFromURL(ingestURL) + " y que el token de enrolamiento sea válido.")
	if registered {
		installVerifyPrintHint("El host ya aparece registrado (" + hardwareID + ") pero sin métricas: revise logs del agente (journalctl -u arxont-agent) o contacte soporte ARXONT con ese hardware_id.")
	} else {
		installVerifyPrintHint("Si el error persiste, genere un nuevo enlace de instalación desde el panel ARXONT y vuelva a ejecutar el script.")
	}
}

var logFirstIngestOnce sync.Once

func logFirstIngestAcceptedOnce(hardwareID string, httpStatus int) {
	logFirstIngestOnce.Do(func() {
		logInfo("first_ingest_ok", "primera ingesta confirmada por ARXONT", map[string]any{
			"hardware_id": hardwareID,
			"http_status": httpStatus,
		})
	})
}

// watchdog_portable.go
//
// Watchdog interno multiplataforma (Bloque C #16). Complementa al
// watchdog systemd existente en Linux (`watchdog.go`) y cubre los
// huecos en Windows y macOS donde no hay infraestructura nativa
// equivalente a `WatchdogSec` de systemd.
//
// PROBLEMA QUE RESUELVE
//
//	En Linux, systemd recibe `WATCHDOG=1` del agente cada N segundos.
//	Si deja de recibirlo, mata el proceso y systemd lo reinicia.
//	En Windows (SCM) y macOS (launchd) no hay equivalente directo: si
//	un goroutine del agente bloquea pero el proceso sigue vivo (zombi
//	colgado), el service manager NO se entera y el cliente queda sin
//	telemetría hasta intervención manual.
//
// ENFOQUE
//
//	El agente debe mantener un "latido" portable: cada ciclo de
//	recolección llama `pingPortableWatchdog()`. Una goroutine paralela
//	verifica cada `portableWatchdogCheckInterval` cuánto tiempo lleva
//	sin pings; si supera `portableWatchdogTimeout`, emite un evento
//	ALERT y (opcional) llama `os.Exit(1)` para que el service manager
//	reinicie el proceso.
//
//	Por defecto el watchdog portable es NO-EXIT: solo alerta y se
//	pueden hacer dashboards/alertas SIEM sobre el evento sin riesgo
//	de bucles de auto-kill. Para activar el self-kill agresivo
//	(equivalente moral a `WatchdogSec` de systemd), exportar:
//	`ARXONT_PORTABLE_WATCHDOG_EXIT=1`.
//
// INVARIANTES
//
//	- En Linux con systemd activo, el watchdog portable está activo
//	  por SUMA (no en sustitución): systemd es la red de seguridad
//	  externa, el portable es la alerta operacional dentro del proceso.
//	- En Windows/macOS bajo SCM/launchd, el watchdog portable es la
//	  única defensa contra hangs internos.
//	- En desarrollo (sin SVC manager), permanece OFF salvo configuración
//	  explícita vía `ARXONT_PORTABLE_WATCHDOG_ENABLED=1`.
//
// CONFIGURACIÓN
//
//	ARXONT_PORTABLE_WATCHDOG_TIMEOUT     default 5m  (5 minutos)
//	ARXONT_PORTABLE_WATCHDOG_CHECK       default 30s
//	ARXONT_PORTABLE_WATCHDOG_EXIT        default 0   (alerta, no kill)
//	ARXONT_PORTABLE_WATCHDOG_ENABLED     default 1 si bajo servicio
package main

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	portableWatchdogTimeoutDefault       = 5 * time.Minute
	portableWatchdogCheckIntervalDefault = 30 * time.Second
)

// portableWatchdogState mantiene el último timestamp visto y un flag
// que indica si el watchdog está activo. Usamos atomic.Int64 para el
// timestamp (nanos UTC) para acceso lock-free desde cualquier goroutine.
type portableWatchdogState struct {
	lastTickNanos atomic.Int64
	enabled       atomic.Bool
}

var portableWatchdog = &portableWatchdogState{}

// pingPortableWatchdog actualiza el último latido. Debe ser llamado
// desde el path crítico (final de runCollectionCycle, fin de drain de
// buffer, etc.). Es lock-free (atomic store) y nunca bloquea.
func pingPortableWatchdog() {
	portableWatchdog.lastTickNanos.Store(time.Now().UnixNano())
}

// lastPortableWatchdogTick devuelve el tiempo del último ping, o
// time.Time{} si el watchdog nunca pingó (estado fresh-start).
func lastPortableWatchdogTick() time.Time {
	n := portableWatchdog.lastTickNanos.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

// startPortableWatchdog lanza la goroutine de verificación.
// Si `enabled` es false al inicio, la goroutine no se lanza (no-op).
//
// El watchdog portable se considera ACTIVO si:
//
//  1. La var `ARXONT_PORTABLE_WATCHDOG_ENABLED=1`, O
//  2. El binario fue invocado con `--service` o detecta un service
//     manager (la determinación se delega al caller; aquí solo
//     respetamos el flag).
//
// El caller (main_runtime.go) decide cuándo activarlo.
func startPortableWatchdog(ctx context.Context) {
	if !portableWatchdog.enabled.Load() {
		return
	}
	timeout := portableWatchdogTimeoutFromEnv()
	check := portableWatchdogCheckIntervalFromEnv()
	exitOnTimeout := portableWatchdogExitOnTimeoutEnabled()

	logInfo("watchdog_portable_start", "watchdog portable activo", map[string]any{
		"timeout":         timeout.String(),
		"check_interval":  check.String(),
		"exit_on_timeout": exitOnTimeout,
		"goos":            runtime.GOOS,
	})

	go portableWatchdogLoop(ctx, check, timeout, exitOnTimeout)
}

// enablePortableWatchdog marca el watchdog como activo. Hace `ping`
// inicial para evitar falso positivo en el primer chequeo.
func enablePortableWatchdog() {
	portableWatchdog.enabled.Store(true)
	pingPortableWatchdog()
}

// disablePortableWatchdog vuelve al estado off (para tests).
func disablePortableWatchdog() {
	portableWatchdog.enabled.Store(false)
}

// portableWatchdogLoop es el bucle de verificación. Cada `check`
// intervalos verifica si el último tick es más viejo que `timeout`.
// Si sí, emite ALERT y (opcionalmente) sale con status 1.
func portableWatchdogLoop(ctx context.Context, check, timeout time.Duration, exitOnTimeout bool) {
	ticker := time.NewTicker(check)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			evaluateWatchdog(timeout, exitOnTimeout)
		}
	}
}

// evaluateWatchdog evalúa una vez si el latido está dentro del timeout.
// Separado para testearlo sin lanzar la goroutine completa.
func evaluateWatchdog(timeout time.Duration, exitOnTimeout bool) {
	last := lastPortableWatchdogTick()
	if last.IsZero() {
		// Nunca tickó: no hay base de comparación.
		return
	}
	since := time.Since(last)
	if since <= timeout {
		return
	}
	logWarn("watchdog_portable_hang", "watchdog portable: ningún tick reciente del path crítico", map[string]any{
		"since_last_tick": since.String(),
		"timeout":         timeout.String(),
		"last_tick":       last.UTC().Format(time.RFC3339),
		"action":          actionForWatchdogTimeout(exitOnTimeout),
	})
	if exitOnTimeout {
		// Salir con status 1 para que el service manager reinicie.
		// Antes notificamos STOPPING=1 a systemd (no-op si no hay systemd).
		notifyStopping()
		watchdogExitFunc(1)
	}
}

func actionForWatchdogTimeout(exitOnTimeout bool) string {
	if exitOnTimeout {
		return "exit_for_restart"
	}
	return "alert_only"
}

// watchdogExitFunc es indireccionable para que los tests sustituyan
// `os.Exit` por un capturador.
var watchdogExitFunc = os.Exit

// portableWatchdogTimeoutFromEnv lee el timeout configurable con
// fallback al default. Rango razonable [30s, 1h]; fuera de eso usa el default.
func portableWatchdogTimeoutFromEnv() time.Duration {
	raw := strings.TrimSpace(os.Getenv("ARXONT_PORTABLE_WATCHDOG_TIMEOUT"))
	if raw == "" {
		return portableWatchdogTimeoutDefault
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return portableWatchdogTimeoutDefault
	}
	if d < 30*time.Second || d > time.Hour {
		return portableWatchdogTimeoutDefault
	}
	return d
}

// portableWatchdogCheckIntervalFromEnv lee el intervalo de chequeo con
// fallback al default. Rango razonable [5s, 5m]; fuera de eso usa default.
func portableWatchdogCheckIntervalFromEnv() time.Duration {
	raw := strings.TrimSpace(os.Getenv("ARXONT_PORTABLE_WATCHDOG_CHECK"))
	if raw == "" {
		return portableWatchdogCheckIntervalDefault
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return portableWatchdogCheckIntervalDefault
	}
	if d < 5*time.Second || d > 5*time.Minute {
		return portableWatchdogCheckIntervalDefault
	}
	return d
}

// portableWatchdogExitOnTimeoutEnabled devuelve true si la var
// `ARXONT_PORTABLE_WATCHDOG_EXIT=1` (o `true`).
func portableWatchdogExitOnTimeoutEnabled() bool {
	raw := strings.TrimSpace(strings.ToLower(os.Getenv("ARXONT_PORTABLE_WATCHDOG_EXIT")))
	if raw == "" {
		return false
	}
	if b, err := strconv.ParseBool(raw); err == nil {
		return b
	}
	return false
}

// portableWatchdogShouldAutoEnable indica si, por convención, el
// watchdog portable debería estar activo en este SO. Lo activamos por
// defecto en Windows/macOS porque son los SO que NO tienen integración
// con systemd; en Linux con systemd, la red de seguridad ya existe.
//
// El caller puede sobrescribir con `ARXONT_PORTABLE_WATCHDOG_ENABLED`
// (valor explícito 1/0, true/false).
func portableWatchdogShouldAutoEnable() bool {
	raw := strings.TrimSpace(strings.ToLower(os.Getenv("ARXONT_PORTABLE_WATCHDOG_ENABLED")))
	if raw != "" {
		if b, err := strconv.ParseBool(raw); err == nil {
			return b
		}
	}
	// Default: activo en Windows/macOS, inactivo en Linux (systemd ya cubre).
	switch runtime.GOOS {
	case "windows", "darwin":
		return true
	default:
		return false
	}
}

// resetPortableWatchdog resetea el estado para aislamiento entre tests.
// Llamado desde t.Cleanup() en tests que activan el watchdog portable.
func resetPortableWatchdog() {
	disablePortableWatchdog()
	portableWatchdog.lastTickNanos.Store(0)
	watchdogExitFunc = os.Exit
}

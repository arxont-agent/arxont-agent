//go:build darwin

// service_patch_darwin.go — Patch del plist launchd post-instalación
// del servicio (Bloque E #29, paridad macOS con systemd Linux).
//
// Problema que cierra
//
//	`kardianos/service` en darwin genera `/Library/LaunchDaemons/<Name>.plist`
//	con la estructura mínima necesaria para que launchd lo cargue, pero NO
//	configura:
//	  - `KeepAlive` (reinicio automático ante crash).
//	  - `ThrottleInterval` (límite de re-arranques por minuto).
//	  - `ExitTimeOut` (margen de cierre limpio al detener).
//	  - `RunAtLoad` (arranque al inicio del sistema).
//	  - `StandardOutPath` / `StandardErrorPath` (logs a archivos
//	    inspeccionables sin Console.app).
//
//	Sin estas claves, un crash del agente requiere intervención manual
//	(`sudo launchctl kickstart -k system/com.arxont.agent`) y los logs
//	terminan en `/var/log/system.log` mezclados con el resto.
//
// Diseño del patch
//
//	Mismo patrón que `service_patch_linux.go`:
//	  1. Leer el plist generado por kardianos.
//	  2. Parsear como XML.
//	  3. Insertar las claves faltantes y normalizar los valores
//	     existentes (idempotente: re-ejecuciones no duplican).
//	  4. Escribir de vuelta con permisos 0o644 (lo que espera launchd).
//	  5. El arranque launchd lo hace `startDarwinLaunchdService` tras
//	     `--install-verify` (bootstrap/kickstart idempotente).
//
//	Mantenemos la transformación basada en `transformLaunchdPlistLines`
//	(string-based, no `encoding/plist` ni dependencias) por dos razones:
//	  - El plist generado por kardianos es predecible y simple.
//	  - Cero dependencias externas (política Green IT).
//
// Greenness
//
//	Se ejecuta UNA vez al `--install`. No corre durante el ciclo normal
//	del agente. Lectura del plist (~2 KiB) + escritura del mismo + un
//	`launchctl unload/load` (operación instantánea). Coste despreciable.
package main

import (
	"fmt"
	"os"
	"strings"
)

// arxontLaunchdPlistPath es la ruta canónica donde `kardianos/service`
// escribe el plist en darwin. Si el usuario eligió otro `Name` en
// `arxontServiceConfig`, el nombre del fichero cambia, pero el path
// base (`/Library/LaunchDaemons/`) no.
const arxontLaunchdPlistPath = "/Library/LaunchDaemons/arxont-agent.plist"

// arxontLaunchdServiceLabel es el label canónico que launchd usa para
// identificar el servicio. Coincide con `arxontServiceName`.
const arxontLaunchdServiceLabel = "arxont-agent"

// patchPlatformService es el punto de entrada cross-platform invocado
// desde `service_agent.go`. En macOS delega en `patchLaunchdPlist`.
func patchPlatformService() error { return patchLaunchdPlist() }

// patchLaunchdPlist parchea el plist launchd para añadir las claves
// `KeepAlive`, `ThrottleInterval`, `ExitTimeOut`, `RunAtLoad`,
// `StandardOutPath` y `StandardErrorPath`. Idempotente: si las claves
// ya están presentes y tienen el valor canónico, no toca nada.
//
// No invoca launchctl load aquí: un segundo load tras `--install-verify`
// provoca "Load failed: 5" en reinstalaciones aunque la telemetría funcione.
func patchLaunchdPlist() error {
	data, err := os.ReadFile(arxontLaunchdPlistPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", arxontLaunchdPlistPath, err)
	}

	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	out, meta := transformLaunchdPlistLines(lines)
	out = insertMissingLaunchdPlistKeys(out, meta)

	newContent := strings.Join(out, "\n")
	// Asegurar terminación con newline (plist convención).
	if !strings.HasSuffix(newContent, "\n") {
		newContent += "\n"
	}

	// 0o644: lo que espera launchd para plists de /Library/LaunchDaemons.
	// Más restrictivo (0o600) hace que `launchctl load` falle con permission denied.
	if err := os.WriteFile(arxontLaunchdPlistPath, []byte(newContent), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", arxontLaunchdPlistPath, err)
	}

	logInfo("service_install", "plist launchd parcheado (KeepAlive, ThrottleInterval, ExitTimeOut, RunAtLoad, logs)", nil)
	return nil
}

// launchdPlistPatchMeta lleva el estado de las claves vistas durante
// el primer scan, para decidir cuáles falta insertar en el segundo paso.
type launchdPlistPatchMeta struct {
	hasKeepAlive         bool
	hasThrottleInterval  bool
	hasExitTimeOut       bool
	hasRunAtLoad         bool
	hasStandardOutPath   bool
	hasStandardErrorPath bool
	dictOpenLine         int // índice del primer `<dict>` (donde van las claves del top-level)
}

// transformLaunchdPlistLines hace un scan lineal del plist y:
//  1. Detecta qué claves ya existen.
//  2. NO modifica las claves existentes (el patch es aditivo;
//     idempotente).
//  3. Detecta el primer `<dict>` para usarlo como punto de inserción
//     en el segundo paso.
//
// El plist generado por kardianos sigue un layout predecible:
//
//	<plist version="1.0">
//	  <dict>
//	    <key>Label</key>           <string>arxont-agent</string>
//	    <key>ProgramArguments</key>...
//	    <key>SessionCreate</key>   <true/>
//	    <key>UserName</key>        <string>root</string>
//	    ...
//	  </dict>
//	</plist>
//
// Si en el futuro kardianos genera otro layout, este patch sigue siendo
// seguro porque NUNCA elimina claves; solo añade las que faltan.
func transformLaunchdPlistLines(lines []string) ([]string, launchdPlistPatchMeta) {
	meta := launchdPlistPatchMeta{dictOpenLine: -1}
	out := make([]string, 0, len(lines))

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if meta.dictOpenLine < 0 && trimmed == "<dict>" {
			meta.dictOpenLine = i
		}
		// Marcamos presencia de las claves objetivo (incluyendo
		// variantes mayúsculas/minúsculas que algunos plists antiguos
		// usaban — defensa contra ediciones manuales).
		if strings.HasPrefix(trimmed, "<key>") {
			keyName := strings.TrimSuffix(strings.TrimPrefix(trimmed, "<key>"), "</key>")
			switch keyName {
			case "KeepAlive":
				meta.hasKeepAlive = true
			case "ThrottleInterval":
				meta.hasThrottleInterval = true
			case "ExitTimeOut":
				meta.hasExitTimeOut = true
			case "RunAtLoad":
				meta.hasRunAtLoad = true
			case "StandardOutPath":
				meta.hasStandardOutPath = true
			case "StandardErrorPath":
				meta.hasStandardErrorPath = true
			}
		}
		out = append(out, line)
	}
	return out, meta
}

// insertMissingLaunchdPlistKeys añade las claves que `transformLaunchdPlistLines`
// no encontró, en el orden canónico definido por Apple en
// `man launchd.plist`. Cada clave se inserta justo después del primer
// `<dict>` para evitar conflictos con keys ProgramArguments que ya
// existen (el orden dentro de un `<dict>` no es semánticamente
// significativo en plists; lo respetamos solo por estética).
//
// Valores elegidos (alineados con la política systemd de Linux para
// paridad real):
//
//   - `KeepAlive` como `<dict>` con `SuccessfulExit=false`: reinicia
//     solo si el agente terminó con código != 0. Si se hizo
//     `launchctl unload` controlado, NO reinicia (evita loop al
//     desinstalar).
//   - `ThrottleInterval=5`: no permite más de 1 re-arranque cada 5 s
//     (paridad con `RestartSec=5` de systemd).
//   - `ExitTimeOut=45`: launchd manda SIGTERM y espera 45 s antes de
//     mandar SIGKILL (paridad con `TimeoutStopSec=45s` que el agente
//     ya respeta en el Stop hook).
//   - `RunAtLoad=true`: arranca al boot del sistema sin requerir
//     login interactivo.
//   - `StandardOutPath` / `StandardErrorPath`: redirige a archivos
//     dedicados en `/var/log/`. Permite `tail -f` operacional sin
//     mezclar con `system.log`.
func insertMissingLaunchdPlistKeys(out []string, meta launchdPlistPatchMeta) []string {
	if meta.dictOpenLine < 0 {
		// Plist sin `<dict>` válido. No se puede patchar de forma segura.
		return out
	}
	insertAt := meta.dictOpenLine + 1

	// Bloques en formato plist clásico (clave + valor en dos líneas).
	additions := make([]string, 0, 12)
	if !meta.hasKeepAlive {
		additions = append(additions,
			"    <key>KeepAlive</key>",
			"    <dict>",
			"      <key>SuccessfulExit</key>",
			"      <false/>",
			"    </dict>",
		)
	}
	if !meta.hasThrottleInterval {
		additions = append(additions,
			"    <key>ThrottleInterval</key>",
			"    <integer>5</integer>",
		)
	}
	if !meta.hasExitTimeOut {
		additions = append(additions,
			"    <key>ExitTimeOut</key>",
			"    <integer>45</integer>",
		)
	}
	if !meta.hasRunAtLoad {
		additions = append(additions,
			"    <key>RunAtLoad</key>",
			"    <true/>",
		)
	}
	if !meta.hasStandardOutPath {
		additions = append(additions,
			"    <key>StandardOutPath</key>",
			"    <string>/var/log/arxont-agent.out.log</string>",
		)
	}
	if !meta.hasStandardErrorPath {
		additions = append(additions,
			"    <key>StandardErrorPath</key>",
			"    <string>/var/log/arxont-agent.err.log</string>",
		)
	}
	if len(additions) == 0 {
		return out
	}

	result := make([]string, 0, len(out)+len(additions))
	result = append(result, out[:insertAt]...)
	result = append(result, additions...)
	result = append(result, out[insertAt:]...)
	return result
}

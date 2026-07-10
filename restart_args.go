// restart_args.go
//
// Filtrado defensivo de argumentos antes de `syscall.Exec` en el path
// de autoupdate (Bloque C #20).
//
// PROBLEMA
//
//	Cuando el agente ejecuta `restartAgentProcess(newBinary)` tras un
//	autoupdate, pasa `os.Args` tal cual al nuevo binario. Si un release
//	posterior elimina o renombra un flag que estaba en `os.Args` (por
//	ejemplo, un flag de debug que se desactivó), el nuevo proceso
//	aborta con "flag provided but not defined: -obsolete-flag". systemd
//	lo reintenta, vuelve a fallar, agota el StartLimitBurst y deja el
//	host sin agente — sin que llegue ningún rollback automático.
//
//	El sidecar `.swap_pending` rescata el rollback solo si el agente
//	llega a marcarse `.health=true`, lo cual no ocurre porque el proceso
//	muere antes del primer ciclo. Resultado: el host se queda offline
//	hasta intervención manual.
//
// MITIGACIÓN
//
//	Antes del `syscall.Exec`, filtrar `os.Args` removiendo flags que NO
//	estén en la whitelist de flags estables del agente. La whitelist
//	es la lista de flags definidos en `main_runtime.go` (la fuente
//	canónica). Cualquier flag fuera de esa whitelist se descarta con
//	un warning estructurado para auditoría.
//
//	Filosofía: PREFERIR perder un flag (degradación a defaults) antes
//	que dejar al host sin agente. Los defaults son válidos y producen
//	telemetría útil — el operador puede reaplicar el flag en el
//	siguiente despliegue.
//
// EXTENSIÓN
//
//	Cuando se añade un flag nuevo en `main_runtime.go`, AGREGARLO también
//	en `stableAgentFlags()` (este archivo). Hay un test en
//	`restart_args_test.go` que falla si la whitelist diverge de la
//	declaración de flags en runtime — esto bloquea PRs olvidadizos.
package main

import (
	"strings"
)

// stableAgentFlags devuelve la lista canónica de flags soportados por
// este binario. ORDEN ALFABÉTICO para facilitar diffs en code review.
// Mantener sincronizado con `flag.Bool/.Duration/.Int/.String` en
// `main_runtime.go`.
func stableAgentFlags() []string {
	return []string{
		"allow-insecure",
		"api-url",
		"clone-recover",
		"clone-recover-dry-run",
		"diag",
		"ebpf-object",
		"env-file",
		"ingest-url",
		"install",
		"install-verify",
		"install-verify-timeout",
		"interval",
		"low-power",
		"mode",
		"retry-delay",
		"service",
		"show-config",
		"uninstall",
		"version",
	}
}

// filterArgsForRestart limpia los argumentos antes de pasarlos al nuevo
// binario en `syscall.Exec`. Mantiene:
//
//   - argv[0] (path del ejecutable) sin tocar.
//   - Flags reconocidos en `stableAgentFlags()` con su valor.
//   - Args POSITIONAL (no comienzan con `-`): el agente no usa positional
//     args en runtime, pero por defensa los preservamos para no romper
//     `--service start|stop|...` (donde "start" es positional).
//
// Descarta:
//
//   - Flags `-foo=bar` o `--foo bar` cuyo nombre no esté en la whitelist.
//
// Devuelve `(cleaned, dropped)`: `cleaned` es la nueva slice de args y
// `dropped` la lista de flags que se removieron (vacío si todo OK; útil
// para loguear con `dropped_flags` y auditar autoupdates futuros).
func filterArgsForRestart(args []string, whitelist []string) (cleaned, dropped []string) {
	if len(args) == 0 {
		return args, nil
	}
	allowed := make(map[string]struct{}, len(whitelist))
	for _, f := range whitelist {
		allowed[f] = struct{}{}
	}
	cleaned = append(cleaned, args[0])

	// Pre-aloc: en >99 % de los casos no hay flags droppeados.
	for i := 1; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			cleaned = append(cleaned, a)
			continue
		}
		// Normalizar a `--flag` (Go acepta `-flag` y `--flag` indistinto).
		bare := strings.TrimLeft(a, "-")
		name := bare
		hasInlineValue := false
		if idx := strings.IndexByte(bare, '='); idx >= 0 {
			name = bare[:idx]
			hasInlineValue = true
		}
		if _, ok := allowed[name]; ok {
			cleaned = append(cleaned, a)
			// Si el flag NO tiene `=valor` y NO es booleano conocido,
			// el siguiente token es su valor → preservar también.
			if !hasInlineValue && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				if !isBooleanAgentFlag(name) {
					cleaned = append(cleaned, args[i+1])
					i++
				}
			}
			continue
		}
		dropped = append(dropped, a)
		// Si el flag desconocido tenía `-foo bar` (sin `=`), también
		// descartar `bar` para no dejarlo como positional huérfano.
		if !hasInlineValue && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			i++ // saltar el supuesto valor
		}
	}
	return cleaned, dropped
}

// isBooleanAgentFlag indica si un flag del agente es booleano (no
// consume el siguiente token como valor). Mantener sincronizado con
// `flag.Bool(...)` en `main_runtime.go`.
func isBooleanAgentFlag(name string) bool {
	switch name {
	case "low-power", "allow-insecure", "install", "install-verify",
		"uninstall", "version", "diag", "show-config":
		return true
	}
	return false
}

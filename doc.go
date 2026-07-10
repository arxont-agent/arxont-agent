// Package main define el punto de entrada del agente ARXONT.
//
// El binario arranca desde main.go y delega en runEntrypoint (main_runtime.go):
// credenciales por archivo env gestionado o variables de entorno (ARXONT_TOKEN);
// URLs por flags (--api-url, --ingest-url) y variables de entorno
// (ARXONT_TOKEN, ARXONT_API_URL, ARXONT_INGEST_URL, compat ARXONT_KEY), sin exigir
// config.json para el despliegue inicial. Tras el bootstrap, también se leen
// %ProgramFiles%\Arxont\.env (Windows) y /etc/arxont/env (Linux) si existen.
// Opcionalmente --install registra el
// proceso como servicio del sistema (systemd / Windows SCM) vía kardianos/service.
//
// La comprobación temprana del entorno y la abstracción por plataforma evitan
// cargar eBPF en hosts no Linux y mantienen la recolección ligera alineada con
// Green IT y la ingesta para cálculo de huella (Ley 1931 / SCI) en backend.
//
// Seguridad (3 capas, paralelo a la ingesta de telemetría):
//   - Capa 1: inventario estructural cada 10 min (security_inventory.go) con hash SHA256
//     de ejecutables (security_crypto.go) → POST /api/v1/agent/security-inventory.
//   - Capa 2: procesos efímeros en Linux (ephemeral_poller_linux.go, 500 ms) en buffer RAM
//     (ephemeral_buffer.go, máx. 100 entradas), fusionados en el payload de inventario.
//   - Telemetría de proceso extendida: num_threads y tcp_connections en ProcessTelemetry
//     (collector_* por OS; Windows devuelve tcp_connections = -1).
//
// Autoupdate del binario en modo servicio: updater.go (semver X.Y.Z + SHA256 del binario),
// versión de release unificada en scripts/lib/agent-version.sh; ver AGENT.md §10.
//
// Resiliencia ante agente bugueado o API key abusada: límites del build oficial y gaps
// de plataforma (rate limit, inventario masivo) en AGENT.md §11.1 y §12.5.
//
// Documentación técnica unificada: agent/AGENT.md (única fuente del módulo).
package main

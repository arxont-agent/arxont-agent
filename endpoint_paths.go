// endpoint_paths.go
//
// Centraliza la derivación de los endpoints del backend a partir de la URL
// principal de ingesta. Antes este conocimiento estaba diseminado en
// sender.go, updater.go y auth.go con TrimSuffix("/api/ingest") en seis
// sitios distintos, lo que hacía imposible introducir un segundo prefijo
// sin riesgo de regresión.
//
// Política de prefijos (PR-1.4 — Consolidación de endpoints B2B):
//
//   1. Prefijo CONSOLIDADO (nuevo, default para instalaciones que solo
//      pasan `--api-url https://host` o `ARXONT_API_URL=https://host`):
//
//          POST  https://host/api/v1/agent/ingest
//          POST  https://host/api/v1/agent/register
//          POST  https://host/api/v1/agent/security-heartbeat
//          POST  https://host/api/v1/agent/security-inventory
//          POST  https://host/api/v1/agent/refresh-token
//          GET   https://host/api/v1/agent/version
//
//      Justificación: el equipo de SecOps del cliente crea una sola regla
//      de firewall y de SSL Inspection sobre el prefijo /api/v1/agent/*.
//      Reduce fricción de despliegue B2B (Fortinet/Palo Alto/Zscaler).
//
//   2. Prefijo LEGACY (compatibilidad eterna; hosts ya instalados con
//      ARXONT_INGEST_URL=https://host/api/ingest siguen funcionando):
//
//          POST  https://host/api/ingest
//          POST  https://host/api/v1/hosts/register
//          (el resto ya estaba bajo /api/v1/agent/*)
//
// El modo se decide MIRANDO la URL de ingesta: si termina en /api/ingest →
// LEGACY; si termina en /api/v1/agent/ingest → CONSOLIDADO. La detección
// es estable y no requiere flag adicional.
package main

import (
	"net/url"
	"strings"
)

// Rutas relativas — fuente única de verdad.
const (
	// Consolidado
	pathConsolidatedIngest        = "/api/v1/agent/ingest"
	pathConsolidatedIngestBatch   = "/api/v1/agent/ingest-batch"
	pathConsolidatedRegister      = "/api/v1/agent/register"
	pathConsolidatedHeartbeat     = "/api/v1/agent/security-heartbeat"
	pathConsolidatedInventory     = "/api/v1/agent/security-inventory"
	pathConsolidatedRefreshToken  = "/api/v1/agent/refresh-token"
	pathConsolidatedVersion       = "/api/v1/agent/version"

	// Legacy
	pathLegacyIngest   = "/api/ingest"
	pathLegacyRegister = "/api/v1/hosts/register"
)

// endpointMode discrimina el tree de paths a usar.
type endpointMode int

const (
	endpointModeLegacy endpointMode = iota
	endpointModeConsolidated
)

// detectEndpointMode infiere el modo a partir de la URL absoluta de ingesta.
//
// Reglas:
//   - URL que termina en `/api/v1/agent/ingest` → CONSOLIDADO.
//   - URL que termina en `/api/ingest`         → LEGACY (default histórico).
//   - Cualquier otra forma                     → LEGACY (modo seguro: el
//     backend siempre acepta las rutas legacy).
func detectEndpointMode(ingestURL string) endpointMode {
	s := strings.TrimRight(strings.TrimSpace(ingestURL), "/")
	if strings.HasSuffix(s, pathConsolidatedIngest) {
		return endpointModeConsolidated
	}
	return endpointModeLegacy
}

// baseURLFromIngest devuelve el origen + cualquier prefijo previo al path
// API (p. ej. cuando hay un reverse-proxy publicando en `/arxont/...`).
//
// Mantiene el path completo SALVO el sufijo de ingest correspondiente al modo.
// Esto preserva configuraciones tipo `https://host/proxy/api/ingest`.
func baseURLFromIngest(ingestURL string) string {
	s := strings.TrimRight(strings.TrimSpace(ingestURL), "/")
	if strings.HasSuffix(s, pathConsolidatedIngest) {
		return strings.TrimSuffix(s, pathConsolidatedIngest)
	}
	if strings.HasSuffix(s, pathLegacyIngest) {
		return strings.TrimSuffix(s, pathLegacyIngest)
	}
	return s
}

// derivedEndpoint devuelve una URL absoluta para uno de los endpoints del
// agente, basándose en el modo detectado a partir de ingestURL.
//
// Las claves aceptadas son los path constants definidos arriba en su forma
// consolidada (p. ej. pathConsolidatedRegister). Esto evita strings ad-hoc
// y permite que herramientas de auditoría tipen el conjunto de endpoints.
func derivedEndpoint(ingestURL, consolidatedPath string) string {
	base := baseURLFromIngest(ingestURL)
	mode := detectEndpointMode(ingestURL)

	if mode == endpointModeConsolidated {
		return base + consolidatedPath
	}

	// Modo legacy: solo `register` tiene un path histórico distinto; el resto
	// de endpoints siempre estuvieron en `/api/v1/agent/*` y no cambian.
	switch consolidatedPath {
	case pathConsolidatedRegister:
		return base + pathLegacyRegister
	default:
		return base + consolidatedPath
	}
}

// normalizeAPIBaseToIngest normaliza la URL base provista por --api-url /
// ARXONT_API_URL. Política:
//
//   - Si la URL ya incluye un path de ingest reconocido (legacy o
//     consolidado), se devuelve tal cual — el operador eligió explícitamente.
//   - Si solo trae host (con o sin slash final), se completa con el path
//     CONSOLIDADO (`/api/v1/agent/ingest`). Esto fija el default por nuevas
//     instalaciones en el prefijo que el SecOps del cliente puede
//     whitelistar con una sola regla.
//
// Nota retrocompatibilidad: `auth.go:normalizeBaseURLToIngest` se delega a
// esta función; el comportamiento histórico (añadir `/api/ingest`) cambia
// SOLO cuando el operador no había escogido un path explícito.
func normalizeAPIBaseToIngest(input string) string {
	s := strings.TrimSpace(input)
	if s == "" {
		return ""
	}

	// Validación mínima de URL para descartar inputs obviamente malformados.
	if u, err := url.Parse(s); err != nil || u.Scheme == "" || u.Host == "" {
		// Si no parsea, dejamos pasar tal cual: las validaciones aguas abajo
		// (validateIngestURLOrExit) emitirán el error claro al operador.
		return s
	}

	trimmed := strings.TrimRight(s, "/")

	if strings.HasSuffix(trimmed, pathConsolidatedIngest) {
		return trimmed
	}
	if strings.HasSuffix(trimmed, pathLegacyIngest) {
		return trimmed
	}
	return trimmed + pathConsolidatedIngest
}

// logging.go
//
// Salida de auditoría en JSON para SIEM y trazabilidad operativa (kgCO2 y ahorro
// proyectado se calculan en backend; aquí registramos señales de entrada y estado
// de ingesta alineadas con Ley 1931 / ISO 14064).
//
// Bloque F #30 — MESSAGE_ID estable por evento
//
//	Cada `event` (string corto, e.g. "buffer_remote_fs") tiene un
//	MESSAGE_ID UUID determinístico (`SHA256(event)[:16]` formato hex).
//	Cuando los logs se ingieren en journald via stdin, este field
//	permite a los operadores correlacionar TODOS los logs del mismo
//	tipo de evento con `journalctl MESSAGE_ID=...`, independientemente
//	del host o de la sesión. Cumple convención systemd para
//	"event classification" sin requerir un catalog pre-registrado.
//
// Bloque F #31 — Rate-limit interno por evento
//
//	Para prevenir log floods (e.g. un bucle de retry pegado contra
//	un backend roto puede generar miles de líneas/min y saturar
//	journald + disk + SIEM costos), cada `event` está limitado a
//	`logRateLimitMaxPerWindow` líneas por `logRateLimitWindow`.
//	Logs suprimidos se cuentan y, cada `logRateLimitReportEveryNDrops`
//	supresiones, se emite UN log de resumen con `event=log_rate_limited`
//	indicando el evento original y cuántos se descartaron.
//	`fatal` no se rate-limita (siempre escribe).
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const jsonLogComponent = "arxont_agent"

var jsonLogMu sync.Mutex
var jsonLogEnc = json.NewEncoder(os.Stdout)

func init() {
	jsonLogEnc.SetEscapeHTML(false)
}

// messageIDFor devuelve el MESSAGE_ID estable para un `event` dado
// (32 chars hex, format systemd). Cacheado vía `messageIDCache` para
// evitar re-computar SHA256 en cada log.
//
// Bloque F #30.
func messageIDFor(event string) string {
	e := strings.TrimSpace(event)
	if e == "" {
		e = "unspecified"
	}
	if v, ok := messageIDCache.Load(e); ok {
		return v.(string)
	}
	sum := sha256.Sum256([]byte("arxont-agent:" + e))
	id := hex.EncodeToString(sum[:16])
	messageIDCache.Store(e, id)
	return id
}

var messageIDCache sync.Map // event(string) → messageID(string)

// Rate-limit por evento (Bloque F #31).
const (
	logRateLimitMaxPerWindow       = 30
	logRateLimitWindow             = time.Minute
	logRateLimitReportEveryNDrops  = 100
	logRateLimitMaxTrackedEvents   = 10_000 // protección OOM si un atacante inunda con eventos únicos
)

type logRateBucket struct {
	mu          sync.Mutex
	count       int           // logs emitidos en la ventana actual
	dropped     int           // logs descartados desde el último resumen
	totalDrops  atomic.Int64  // total acumulado (para `log_rate_limited.total_dropped`)
	windowStart time.Time
}

type logRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*logRateBucket
}

var logRateLimiterInstance = &logRateLimiter{buckets: make(map[string]*logRateBucket)}

// allow devuelve (true, 0) si el log puede emitirse; (false, dropsToReport)
// si está rate-limited y el caller debería emitir un resumen.
// `dropsToReport > 0` solo ocurre cuando se cruza un múltiplo de
// `logRateLimitReportEveryNDrops` desde el último resumen del evento.
func (r *logRateLimiter) allow(event string) (allow bool, dropsToReport int) {
	r.mu.Lock()
	if len(r.buckets) >= logRateLimitMaxTrackedEvents {
		// Cap protector: no creamos más buckets, dejamos pasar todo
		// para no enmascarar eventos nuevos legítimos.
		r.mu.Unlock()
		return true, 0
	}
	b, ok := r.buckets[event]
	if !ok {
		b = &logRateBucket{windowStart: time.Now()}
		r.buckets[event] = b
	}
	r.mu.Unlock()

	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()

	if now.Sub(b.windowStart) >= logRateLimitWindow {
		b.count = 0
		b.dropped = 0
		b.windowStart = now
	}
	if b.count < logRateLimitMaxPerWindow {
		b.count++
		return true, 0
	}
	// Rate-limited.
	b.dropped++
	b.totalDrops.Add(1)
	if b.dropped%logRateLimitReportEveryNDrops == 0 {
		return false, b.dropped
	}
	return false, 0
}

// resetLogRateLimiterForTest limpia el estado. Sólo tests.
func resetLogRateLimiterForTest() {
	logRateLimiterInstance.mu.Lock()
	defer logRateLimiterInstance.mu.Unlock()
	logRateLimiterInstance.buckets = make(map[string]*logRateBucket)
}

// logJSON escribe una línea NDJSON (un objeto JSON por línea).
//
// Inyecta:
//   - `message_id` estable por evento (Bloque F #30).
//   - Aplica rate-limit por evento; los `fatal` siempre pasan (Bloque F #31).
//
// Cuando un log es suprimido y se alcanza un múltiplo de
// `logRateLimitReportEveryNDrops`, se emite un log de resumen
// `event=log_rate_limited` con el evento original y el conteo.
func logJSON(level, msg, event string, fields map[string]any) {
	// fatal siempre pasa (nunca se debe ocultar un fatal por rate-limit).
	if level != "fatal" {
		ok, drops := logRateLimiterInstance.allow(event)
		if !ok {
			if drops > 0 {
				writeLogRecord("warn", "rate-limited logs suprimidos en la ventana actual", "log_rate_limited", map[string]any{
					"suppressed_event": event,
					"suppressed_count": drops,
					"window_seconds":   logRateLimitWindow.Seconds(),
				})
			}
			return
		}
	}
	writeLogRecord(level, msg, event, fields)
}

// writeLogRecord es el writer "bajo" sin rate-limit; usado tanto por
// `logJSON` como por el self-report del rate-limiter (que no debe
// recursar en `logJSON` para evitar deadlocks de buckets).
func writeLogRecord(level, msg, event string, fields map[string]any) {
	rec := map[string]any{
		"ts":         time.Now().UTC().Format(time.RFC3339Nano),
		"level":      level,
		"component":  jsonLogComponent,
		"msg":        msg,
		"event":      event,
		"message_id": messageIDFor(event),
	}
	for k, v := range fields {
		if v == nil {
			continue
		}
		rec[k] = v
	}
	jsonLogMu.Lock()
	defer jsonLogMu.Unlock()
	_ = jsonLogEnc.Encode(rec)
}

func logDebug(event, msg string, fields map[string]any) {
	logJSON("debug", msg, event, fields)
}

func logInfo(event, msg string, fields map[string]any) {
	logJSON("info", msg, event, fields)
}

func logWarn(event, msg string, fields map[string]any) {
	logJSON("warn", msg, event, fields)
}

func logError(event, msg string, fields map[string]any) {
	logJSON("error", msg, event, fields)
}

func logFatal(event, msg string, fields map[string]any) {
	logJSON("fatal", msg, event, fields)
	os.Exit(1)
}

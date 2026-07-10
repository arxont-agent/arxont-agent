// sender.go
//
// Cliente HTTP de ingesta para enviar snapshots al backend con autenticación,
// cabecera ngrok-skip-browser-warning y reintentos con backoff ante caídas
// transitorias del backend.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// httpClient es el cliente HTTP usado para ingesta y registro de host.
// Centralizado en http_transport.go: TLS 1.2+, proxy del entorno y CA bundle
// corporativa opcional (ARXONT_CA_BUNDLE) para entornos con SSL Inspection.
var httpClient = &http.Client{
	Timeout:   10 * time.Second,
	Transport: buildHTTPTransport(defaultIngestTransportOptions()),
}

// securityHTTPClient reutilizado en heartbeat e inventario (evita alloc por request).
// Mismo transport que httpClient pero con timeout total más corto: los endpoints
// de seguridad son best-effort y no deben retrasar el ciclo principal.
var securityHTTPClient = &http.Client{
	Timeout:   securityHeartbeatHTTPTimeout,
	Transport: buildHTTPTransport(defaultIngestTransportOptions()),
}

const (
	maxErrorBodyBytes           = 4096
	maxSuccessResponseBodyBytes = 512 * 1024 // límite al vaciar cuerpo 2xx (keep-alive sin DoS)
	headerNgrokSkipBrowser      = "ngrok-skip-browser-warning"

	retryMaxAttempts = 6
	retryInitial     = 500 * time.Millisecond
	retryMaxWait     = 30 * time.Second

	securityHeartbeatHTTPTimeout = 8 * time.Second

	// securityExponentialMaxAttempts es el tope de intentos del backoff
	// exponencial aplicado a heartbeat e inventario de seguridad (Capa 2).
	// Progresión 1s → 2s → 4s → 8s → 16s, cap en 60s. 5 intentos cubren
	// outages cortos (~31s en peor caso) sin acumular goroutines
	// indefinidas cuando el backend está caído de verdad — el siguiente
	// ciclo del agente reintentará igual.
	//
	// Bloque C (#17): las constantes legacy `securityHTTPRetryAttempts` y
	// `securityHTTPRetryDelay` (3 intentos × 5s fijos) fueron eliminadas
	// al migrar a backoff exponencial; este comentario las documenta como
	// rastro histórico para git blame.
	securityExponentialMaxAttempts = 5

	tokenRefreshCooldown     = 1 * time.Hour
	registerRateLimitBackoff = 1 * time.Hour
	ingestRateLimitBackoff   = 60 * time.Second

	// registerJitterFraction define el ±% de jitter sobre el backoff
	// exponencial del registro de host. Mitiga "thundering herd" cuando
	// muchos hosts caen y reintentan a la vez tras outage del backend.
	// 0.25 (±25 %) es el valor recomendado por Marc Brooker (AWS) en
	// "Exponential Backoff And Jitter" — equilibrio entre dispersión y
	// progreso individual razonable. Bloque C (#18).
	registerJitterFraction = 0.25
)

// httpStatusError asocia un código HTTP a un fallo de POST de seguridad (inventario/heartbeat).
type httpStatusError struct {
	status int
	msg    string
}

func (e *httpStatusError) Error() string { return e.msg }

func newHTTPStatusError(status int, format string, args ...any) error {
	return &httpStatusError{status: status, msg: fmt.Sprintf(format, args...)}
}

// retryHTTP ejecuta fn hasta attempts veces con delay fijo entre fallos reintentables
// (red o HTTP 5xx según shouldRetryHTTP). Respeta ctx.Done() entre intentos.
func retryHTTP(ctx context.Context, attempts int, delay time.Duration, fn func() error) error {
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			if err := sleepCtx(ctx, delay); err != nil {
				return err
			}
		}
		lastErr = fn()
		if lastErr == nil {
			return nil
		}
		status := 0
		var he *httpStatusError
		if errors.As(lastErr, &he) {
			status = he.status
		}
		if !shouldRetryHTTP(status, lastErr) {
			return lastErr
		}
	}
	return lastErr
}

// securityHeartbeatNetAccum calcula deltas de contadores de red entre heartbeats consecutivos
// (Green IT: el backend suma solo el tráfico desde el último envío, no contadores crudos de arranque).
type securityHeartbeatNetAccum struct {
	mu sync.Mutex
	rx uint64
	tx uint64
	ok bool
}

func (a *securityHeartbeatNetAccum) consumeDeltas(currentRx, currentTx uint64) (drx, dtx uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.ok {
		a.ok = true
		a.rx, a.tx = currentRx, currentTx
		return 0, 0
	}
	if currentRx >= a.rx {
		drx = currentRx - a.rx
	} else {
		drx = currentRx
	}
	if currentTx >= a.tx {
		dtx = currentTx - a.tx
	} else {
		dtx = currentTx
	}
	a.rx, a.tx = currentRx, currentTx
	return drx, dtx
}

// ingestAPIResult refleja la respuesta JSON del backend tras /api/ingest.
// carbon_grams y métricas agregadas se calculan server-side; tras la ingesta
// el backend puede devolver carbon_calculation_method ("measured" | "estimated_tdp" | "estimated_cpu")
// según si usó potencia RAPL, TDP estático del snapshot o fallback por CPU%.
type ingestAPIResult struct {
	Status                  string `json:"status"`
	SnapshotID              int64  `json:"snapshot_id,omitempty"`
	HostID                  int64  `json:"host_id,omitempty"`
	Inserted                bool   `json:"inserted"`
	Reason                  string `json:"reason,omitempty"`
	AgentPolicy             string `json:"agent_policy,omitempty"`
	RetryAfterSec           int    `json:"retry_after_sec,omitempty"`
	CarbonCalculationMethod string `json:"carbon_calculation_method,omitempty"`
}

type registerHostRequest struct {
	HardwareID     string `json:"hardware_id"`
	ServerID       string `json:"server_id"`
	OS             string `json:"os"`
	Architecture   string `json:"architecture"`
	CPUModel       string `json:"cpu_model"`
	HardwareVendor string `json:"hardware_vendor"`
	CloudProvider  string `json:"cloud_provider,omitempty"`
	CloudRegion    string `json:"cloud_region,omitempty"`
	InstanceType   string `json:"instance_type,omitempty"`
	DetectedVirtualization string `json:"detected_virtualization,omitempty"`
}

type registerHostResponse struct {
	HostID            int64   `json:"host_id"`
	ServerID          string  `json:"server_id"`
	Registered        bool    `json:"registered"`
	OrgAPIKey         string  `json:"org_api_key"`
	RegisterKind      string  `json:"register_kind,omitempty"`
	SupersededHostIDs []int64 `json:"superseded_host_ids,omitempty"`
	AgentPolicy       string  `json:"agent_policy,omitempty"`
	MonitoringStatus  string  `json:"monitoring_status,omitempty"`
	RetryAfterSec     int    `json:"retry_after_sec,omitempty"`
}

// RegisterHostResult encapsula el resultado de registerHost para callers y tests.
type RegisterHostResult struct {
	StatusCode        int
	OrgAPIKey         string
	HostID            int64
	RegisterKind      string
	SupersededHostIDs []int64
	Err               error
}

// postHTTPError transporta status y Retry-After de respuestas fallidas del backend.
type postHTTPError struct {
	status     int
	body       string
	retryAfter time.Duration
}

func (e *postHTTPError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("status=%d body=%s", e.status, strings.TrimSpace(e.body))
}

func retryAfterFromError(err error) time.Duration {
	var he *postHTTPError
	if errors.As(err, &he) && he != nil {
		return he.retryAfter
	}
	return 0
}

// errRegisterHostLimitReached indica que el registro fue rechazado por cuota de hosts del plan.
var errRegisterHostLimitReached = errors.New("host_limit_reached")

type refreshTokenRequest struct {
	HardwareID string `json:"hardware_id"`
}

type refreshTokenResponse struct {
	OrgAPIKey string `json:"org_api_key"`
	Message   string `json:"message"`
}

type agentTokenManager struct {
	mu                 sync.Mutex
	token              string
	lastRefreshAttempt time.Time
}

func newAgentTokenManager(initialToken string) *agentTokenManager {
	return &agentTokenManager{token: strings.TrimSpace(initialToken)}
}

func (m *agentTokenManager) currentToken() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.token
}

func (m *agentTokenManager) shouldAttemptRefresh(now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.lastRefreshAttempt.IsZero() && now.Sub(m.lastRefreshAttempt) < tokenRefreshCooldown {
		return false
	}
	m.lastRefreshAttempt = now
	return true
}

func (m *agentTokenManager) setTokenAndPersist(newToken string) error {
	token := strings.TrimSpace(newToken)
	if token == "" {
		return errors.New("token vacío")
	}
	envPath := arxontManagedEnvFilePath()
	if strings.TrimSpace(envPath) == "" {
		envPath = ".env"
	}
	if err := UpdateTokenInEnvFile(envPath, token); err != nil {
		return err
	}
	_ = os.Setenv("ARXONT_TOKEN", token)
	m.mu.Lock()
	m.token = token
	m.mu.Unlock()
	return nil
}

func maskTokenForLog(token string) string {
	return maskAPIKey(strings.TrimSpace(token))
}

// applyArxontOutHeaders fija las cabeceras estándar de salida del agente.
//
// Justificación de cada cabecera:
//   - Content-Type: payload siempre JSON.
//   - X-Arxont-Key: credencial de autenticación del agente.
//   - User-Agent: identificable ("ArxontAgent/<ver> (<os>/<arch>)") para que el
//     SecOps del cliente pueda crear reglas de bypass específicas en su DPI/WAF
//     sin tener que inspeccionar todo el tráfico HTTPS del host.
//   - ngrok-skip-browser-warning: SOLO si ARXONT_NGROK_SKIP=1 (desarrollo a
//     través de túneles ngrok). En producción no se envía porque cabeceras
//     desconocidas levantan banderas en WAFs corporativos.
//   - X-Arxont-Request-ID: trazabilidad opcional cuando el caller la suministra.
func applyArxontOutHeaders(req *http.Request, apiKey, requestID string) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Arxont-Key", apiKey)
	req.Header.Set("User-Agent", userAgentString())
	if ngrokSkipBrowserEnabled() {
		req.Header.Set(headerNgrokSkipBrowser, "true")
	}
	if rid := strings.TrimSpace(requestID); rid != "" {
		req.Header.Set("X-Arxont-Request-ID", rid)
	}
}

func sendSnapshot(ctx context.Context, ingestURL, apiKey string, snapshot Snapshot) (int, *ingestAPIResult, error) {
	data, err := json.Marshal(snapshot)
	if err != nil {
		return 0, nil, err
	}
	return sendPayload(ctx, ingestURL, apiKey, data, strings.TrimSpace(snapshot.UUID))
}

// ingestRequestIDFromJSON extrae el campo uuid del JSON persistido en el buffer
// para reenviar el mismo X-Arxont-Request-ID que el snapshot original.
func ingestRequestIDFromJSON(data []byte) string {
	var stub struct {
		UUID string `json:"uuid"`
	}
	if err := json.Unmarshal(data, &stub); err != nil {
		return ""
	}
	return strings.TrimSpace(stub.UUID)
}

func sendPayload(ctx context.Context, ingestURL, apiKey string, data []byte, requestID string) (int, *ingestAPIResult, error) {
	return postJSONWithRetry(ctx, strings.TrimSpace(ingestURL), apiKey, data, requestID)
}

// ErrIngestDropped indica HTTP 200 con status dropped: el backend no insertó el snapshot.
var ErrIngestDropped = errors.New("ingest dropped by backend")

func errorIfIngestDropped(res *ingestAPIResult) error {
	if res != nil && res.Status == "dropped" {
		reason := strings.TrimSpace(res.Reason)
		if reason == "" {
			return fmt.Errorf("%w", ErrIngestDropped)
		}
		return fmt.Errorf("%w: %s", ErrIngestDropped, reason)
	}
	return nil
}

// sendPayloadForDrain envía un payload del buffer y falla si el backend responde dropped,
// para que localBuffer.drain no borre entradas no insertadas.
// retrySecurityExponential reintenta operaciones de seguridad con backoff 1s→2s→4s→… (máx 60s).
func retrySecurityExponential(ctx context.Context, fn func() error) error {
	delay := time.Second
	var lastErr error
	for attempt := 0; attempt < securityExponentialMaxAttempts; attempt++ {
		if attempt > 0 {
			if err := sleepCtx(ctx, delay); err != nil {
				return err
			}
			delay *= 2
			if delay > 60*time.Second {
				delay = 60 * time.Second
			}
		}
		lastErr = fn()
		if lastErr == nil {
			return nil
		}
		status := 0
		var he *httpStatusError
		if errors.As(lastErr, &he) {
			status = he.status
		}
		if !shouldRetryHTTP(status, lastErr) {
			return lastErr
		}
	}
	return lastErr
}

func sendPayloadForDrain(ctx context.Context, ingestURL, apiKey string, payload []byte, requestID string) error {
	// #22: durante drain, comprimimos el body con gzip. El backend tiene un
	// middleware (`withGzipRequestDecompression`) que infla el body
	// transparentemente para el handler. Si el agente apunta a un backend
	// viejo sin ese middleware, el handler verá un body opaco y responderá
	// 400 — el reintento posterior caerá por shouldRetryHTTP (no se reintenta
	// 400 → se eleva al caller). En la práctica el rollout del backend es
	// previo al del agente, así que esto cubre el caso "agente antes que
	// backend" solo en lab.
	//
	// El envío en vivo (cada 5 s, 1 snapshot) NO se comprime: el ahorro es
	// despreciable (~5.8 KiB → ~1.5 KiB) y agrega CPU por ciclo. Solo el
	// drain compensa: 17 000 snapshots × ~5 KiB → ~85 MiB sin compresión vs
	// ~12 MiB con gzip.
	body, encoding, err := maybeGzipForDrain(payload)
	if err != nil {
		return err
	}
	_, res, err := postJSONWithRetryEncoded(ctx, strings.TrimSpace(ingestURL), apiKey, body, encoding, requestID)
	if err != nil {
		return err
	}
	return errorIfIngestDropped(res)
}

// maybeGzipForDrain decide si vale la pena comprimir un body dado. Por debajo
// de `drainCompressMinBytes` (snapshots muy pequeños o errores de marshal)
// devolvemos el body tal cual: el header gzip añade ~20 B y el ratio se
// invierte.
func maybeGzipForDrain(plain []byte) (body []byte, encoding string, err error) {
	if len(plain) < drainCompressMinBytes {
		return plain, "", nil
	}
	buf, err := gzipBytes(plain)
	if err != nil {
		// Si gzip falla (poco probable: solo OOM extremo), enviamos sin
		// comprimir antes que abortar el drain.
		return plain, "", nil //nolint:nilerr // degradación intencional al envío plain
	}
	return buf, "gzip", nil
}

// gzipBytes comprime `plain` y devuelve el body gzip-encoded. Usa nivel
// `gzip.BestSpeed` (1): el coste CPU del drain pesa más que el factor de
// compresión adicional — pasar de L1 a L6 da ~5% extra de ratio a cambio
// de ~3× el CPU. El agente debe mantenerse < 1% de CPU promedio.
func gzipBytes(plain []byte) ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(len(plain) / 6) // estimación conservadora del ratio típico
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(plain); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// drainCompressMinBytes: por debajo de este umbral no se comprime. Un
// snapshot real está MUY por encima (≥3 KiB), por lo que esto solo cubre
// payloads anómalos (ej. body vacío de error rara).
const drainCompressMinBytes = 1024

// --- Batch drain (#23) -------------------------------------------------------
//
// El drain agrupa hasta `drainBatchSize` snapshots en un único POST contra
// `/api/v1/agent/ingest-batch`. El backend procesa cada snapshot en su propia
// transacción y devuelve un slot por UUID con `{status, reason, inserted}`.
//
// Fallback (#23): si el backend devuelve 404, asumimos que NO conoce el
// endpoint y volvemos a POST individuales. Esto cubre el escenario
// "agente nuevo + backend viejo" durante rollouts B2B.

// drainBatchSize — número de snapshots por POST en drain. Elegido en sintonía
// con `maxBatchSnapshots` del backend (50). Sin esto, el agente podría enviar
// batches que el backend rechazaría sistemáticamente con 400.
const drainBatchSize = 50

// ingestBatchResultItem refleja un item del array `results` devuelto por
// /api/v1/agent/ingest-batch. Mantiene shape estable con el backend (ver
// `backend/handlers_agent_ingest_batch.go::ingestBatchResultItem`).
type ingestBatchResultItem struct {
	UUID                    string `json:"uuid"`
	Status                  string `json:"status"`
	Reason                  string `json:"reason,omitempty"`
	Inserted                bool   `json:"inserted"`
	SnapshotID              int64  `json:"snapshot_id,omitempty"`
	CarbonCalculationMethod string `json:"carbon_calculation_method,omitempty"`
}

// ingestBatchResponse es el cuerpo de respuesta del endpoint batch.
type ingestBatchResponse struct {
	Results []ingestBatchResultItem `json:"results"`
}

// errBatchEndpointUnsupported indica al caller que el backend NO entiende
// `/api/v1/agent/ingest-batch` (404). El caller debe degradar a envío
// individual sin marcar el ciclo como fallido.
var errBatchEndpointUnsupported = errors.New("batch endpoint unsupported by backend (404)")

// ingestBatchURLFromIngest deriva la URL absoluta del endpoint batch a
// partir de la URL de ingesta normalizada (consolidada o legacy).
func ingestBatchURLFromIngest(ingestURL string) string {
	return derivedEndpoint(ingestURL, pathConsolidatedIngestBatch)
}

// sendBatchForDrain envía un batch de payloads JSON contra
// `/api/v1/agent/ingest-batch`. El body se comprime con gzip (mismo
// patrón que el envío individual de drain — ver `sendPayloadForDrain`).
//
// Devuelve los resultados en el mismo orden que `payloads` para que el
// caller pueda mapear cada slot a la clave correspondiente del buffer.
// Si el backend responde 404, devuelve `errBatchEndpointUnsupported` para
// que el caller caiga al fallback de POST individuales.
func sendBatchForDrain(ctx context.Context, ingestURL, apiKey string, payloads [][]byte) ([]ingestBatchResultItem, error) {
	if len(payloads) == 0 {
		return nil, nil
	}
	// Construir body sin doble-marshal: cada payload ya es JSON válido
	// del snapshot persistido en bbolt; lo embebemos vía json.RawMessage
	// para evitar re-serializar (ahorro Green IT en drains masivos).
	raws := make([]json.RawMessage, len(payloads))
	for i, p := range payloads {
		raws[i] = p
	}
	envelope := struct {
		Batch []json.RawMessage `json:"batch"`
	}{Batch: raws}
	body, err := json.Marshal(envelope)
	if err != nil {
		return nil, fmt.Errorf("batch marshal: %w", err)
	}

	encoded, encoding, err := maybeGzipForDrain(body)
	if err != nil {
		return nil, err
	}

	url := ingestBatchURLFromIngest(ingestURL)
	// El batch no se reintenta a nivel de transporte: si falla la red,
	// el caller (drain loop) corta y reintenta el batch entero en la
	// próxima ventana. Los retries dentro del batch enmascararían
	// idempotencia (ON CONFLICT en el backend ya cubre re-envíos).
	status, parsed, err := doBatchPostOnce(ctx, url, apiKey, encoded, encoding)
	if err != nil {
		if status == http.StatusNotFound {
			return nil, errBatchEndpointUnsupported
		}
		return nil, err
	}
	if len(parsed.Results) != len(payloads) {
		// Backend cumplió el contrato pero devolvió un nº de slots
		// diferente al pedido. No podemos mapear con seguridad, así que
		// fallamos: el caller dejará los snapshots en buffer y el
		// siguiente ciclo reintentará.
		return nil, fmt.Errorf("batch length mismatch: sent=%d got=%d", len(payloads), len(parsed.Results))
	}
	return parsed.Results, nil
}

// doBatchPostOnce ejecuta un POST único contra el endpoint batch.
// Devuelve el status HTTP siempre que la respuesta llegue al transporte
// (para que el caller pueda discriminar 404 → fallback vs 5xx → reintento).
func doBatchPostOnce(ctx context.Context, url, apiKey string, body []byte, encoding string) (int, *ingestBatchResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	applyArxontOutHeaders(req, apiKey, "")
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSuccessResponseBodyBytes))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		retryAfter := retryAfterFromHeader(resp.Header)
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		body := strings.TrimSpace(string(b))
		return resp.StatusCode, nil, &postHTTPError{
			status:     resp.StatusCode,
			body:       body,
			retryAfter: retryAfter,
		}
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxSuccessResponseBodyBytes))
	var parsed ingestBatchResponse
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return resp.StatusCode, nil, fmt.Errorf("batch decode: %w", err)
		}
	}
	return resp.StatusCode, &parsed, nil
}

// batchItemRetainable devuelve true si una entrada del buffer debe
// MANTENERSE local (no eliminarse) tras procesar la respuesta del batch.
//
// Política:
//   - status "ok" (insertado o duplicado idempotente) → borrar.
//   - status "dropped" con reason transitorio (quota_host_exceeded) → MANTENER
//     y reintentar más adelante (igual que en el path individual: el ciclo
//     vuelve a aplicar cuota al rato).
//   - status "dropped" con reason permanente (host_excedente, host_archivado,
//     trial_vencido, host_paused, host_limit_reached) → borrar; reintentarlos
//     solo desperdicia tráfico.
//   - status "rejected" (invalid_payload, timestamp_future) → borrar
//     definitivamente; el snapshot está corrupto y bloquearía el drain.
//   - status vacío o desconocido → mantener (fail-safe).
func batchItemRetainable(item ingestBatchResultItem) bool {
	switch strings.TrimSpace(item.Status) {
	case "ok":
		return false
	case "rejected":
		return false
	case "dropped":
		switch strings.TrimSpace(item.Reason) {
		case "quota_host_exceeded", "quota_exceeded":
			return true
		default:
			return false
		}
	default:
		return true
	}
}

// sendBufferOverflowNotice informa al backend pérdida de telemetría tras ENOSPC (best-effort).
func sendBufferOverflowNotice(ctx context.Context, ingestURL, apiKey string, base Snapshot, lost int) {
	if lost <= 0 {
		return
	}
	notice := base
	notice.UUID = uuid.NewString()
	notice.Status = "overflow_detected"
	notice.OverflowEntriesLost = lost
	notice.CapturedAt = time.Now().UTC()
	notice.ProcessesList = nil
	if _, _, err := sendSnapshot(ctx, ingestURL, apiKey, notice); err != nil {
		logWarn("buffer_overflow_notice", "no se pudo informar overflow_detected al backend", map[string]any{
			"error":                 err.Error(),
			"overflow_entries_lost": lost,
		})
		return
	}
	logInfo("buffer_overflow_notice", "overflow_detected enviado al backend", map[string]any{
		"overflow_entries_lost": lost,
	})
}

func postJSONWithRetry(ctx context.Context, url, apiKey string, body []byte, requestID string) (int, *ingestAPIResult, error) {
	return postJSONWithRetryEncoded(ctx, url, apiKey, body, "", requestID)
}

// postJSONWithRetryEncoded comparte la lógica de reintentos con
// `postJSONWithRetry` pero acepta opcionalmente un `Content-Encoding`
// (típicamente "gzip" para drain, ver #22). Cuando `encoding` es "" se
// comporta exactamente como antes para no alterar la ruta caliente del
// envío en vivo.
func postJSONWithRetryEncoded(ctx context.Context, url, apiKey string, body []byte, encoding, requestID string) (int, *ingestAPIResult, error) {
	var lastStatus int
	var lastErr error
	backoff := retryInitial

	for attempt := 0; attempt < retryMaxAttempts; attempt++ {
		if attempt > 0 {
			logWarn("http_retry", "reintento de ingesta tras fallo o backend no disponible", map[string]any{
				"attempt":     attempt + 1,
				"max":         retryMaxAttempts,
				"backoff_ms":  backoff.Milliseconds(),
				"last_status": lastStatus,
				"error":       errString(lastErr),
				"encoding":    encoding,
			})
			if err := sleepCtx(ctx, backoff); err != nil {
				return lastStatus, nil, err
			}
			if next := time.Duration(float64(backoff) * 2); next > retryMaxWait {
				backoff = retryMaxWait
			} else {
				backoff = next
			}
		}

		status, res, err := doPostOnce(ctx, url, apiKey, body, encoding, requestID)
		lastStatus = status
		lastErr = err
		if err == nil {
			return status, res, nil
		}
		if !shouldRetryIngestHTTP(status, err) {
			return status, res, err
		}
	}
	return lastStatus, nil, lastErr
}

func doPostOnce(ctx context.Context, url, apiKey string, body []byte, encoding, requestID string) (int, *ingestAPIResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	applyArxontOutHeaders(req, apiKey, requestID)
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSuccessResponseBodyBytes))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		retryAfter := retryAfterFromHeader(resp.Header)
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, nil, &postHTTPError{
			status:     resp.StatusCode,
			body:       strings.TrimSpace(string(b)),
			retryAfter: retryAfter,
		}
	}

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxSuccessResponseBodyBytes))
	var parsed ingestAPIResult
	if len(raw) > 0 && json.Valid(raw) {
		_ = json.Unmarshal(raw, &parsed)
	}
	return resp.StatusCode, &parsed, nil
}

// shouldRetryRegisterHTTP igual que shouldRetryHTTP salvo 429: reintentar register
// en ráfaga agota el cupo del backend y no acelera el alta.
func shouldRetryRegisterHTTP(status int, err error) bool {
	if status == http.StatusTooManyRequests {
		return false
	}
	return shouldRetryHTTP(status, err)
}

// shouldRetryIngestHTTP evita reintentar 429 en ingesta: amplifica el rate limit
// del backend (misma lección que register). Respeta Retry-After vía backoff del caller.
func shouldRetryIngestHTTP(status int, err error) bool {
	if status == http.StatusTooManyRequests {
		return false
	}
	return shouldRetryHTTP(status, err)
}

func shouldRetryHTTP(status int, err error) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden, http.StatusBadRequest, http.StatusNotFound, http.StatusConflict:
		return false
	}
	if status >= 400 && status < 500 {
		return false
	}
	if status >= 500 {
		return true
	}
	// status == 0: fallo de transporte antes de respuesta HTTP
	if err != nil && status == 0 {
		var ne net.Error
		if errors.As(err, &ne) {
			return true
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return true
		}
		return true
	}
	return false
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// AgentSecurityInventoryPayload es el cuerpo de POST /api/v1/agent/security-inventory (Capa 1).
type AgentSecurityInventoryPayload struct {
	HardwareID string                 `json:"hardware_id"`
	CapturedAt string                 `json:"captured_at"`
	Processes  []ProcessInventoryItem `json:"processes"`
}

// ProcessInventoryItem describe presencia de un ejecutable en el inventario estructural.
// Sha256Hash replica executable_hash (nombre del spec del informe).
type ProcessInventoryItem struct {
	Name           string      `json:"name"`
	ExecutablePath string      `json:"executable_path"`
	ExecutableHash string      `json:"executable_hash"`
	Sha256Hash     string      `json:"sha256_hash"`
	ProcessKind    ProcessKind `json:"process_kind,omitempty"`
	PPID           int32       `json:"ppid,omitempty"`
	UID            int32       `json:"uid,omitempty"`
	// Username es la cuenta del SO que ejecuta el proceso (gopsutil UsernameWithContext).
	Username       string      `json:"username,omitempty"`
}

// agentSecurityHeartbeatPayload refleja backend.AgentSecurityHeartbeat (solo campos usados por el agente).
type agentSecurityHeartbeatPayload struct {
	HardwareID       string    `json:"hardware_id"`
	CapturedAt       time.Time `json:"captured_at"`
	ProcessNames     []string  `json:"process_names"`
	NetworkRxBytes   uint64    `json:"network_rx_bytes"`
	NetworkTxBytes   uint64    `json:"network_tx_bytes"`
	CPUAvgPercent    float64   `json:"cpu_avg_percent"`
	CPUMaxPercent    float64   `json:"cpu_max_percent"`
	EnergySourceType string    `json:"energy_source_type,omitempty"`
	PowerWattsAvg    float64   `json:"power_watts_avg,omitempty"`
}

type agentSecurityHeartbeatResponse struct {
	Acknowledged         bool     `json:"acknowledged"`
	NewProcessesDetected []string `json:"new_processes_detected"`
	AlertsCreated        int      `json:"alerts_created"`
	Reason               string   `json:"reason,omitempty"`
}

// linuxTaskCommLen es la longitud máxima del comm Linux (TASK_COMM_LEN incl. NUL).
// Alineado con backend/anomaly_detector.go para prefijos de comm truncado.
const linuxTaskCommLen = 15

// globalSafeToolNames lista utilidades Unix de mantenimiento efímero que no deben
// alimentar process_names del heartbeat (equivalente a globalSafeProcessNames del backend).
var globalSafeToolNames = func() map[string]struct{} {
	names := []string{
		"cut", "sed", "awk", "sort", "wc", "uniq", "paste", "xargs", "find",
		"head", "tail", "tr", "tee", "diff", "cat", "echo", "printf", "basename",
		"dirname", "readlink", "realpath", "stat", "file", "strings", "od",
		"sadc", "sysstat", "sa1", "sa2", "iostat", "vmstat", "mpstat", "pidstat",
		"sar", "dmesg", "lsof", "strace", "ltrace", "perf",
		"sessionclean", "fwupd", "fwupdmgr", "fwupdagent", "sd-close", "systemd-run",
		"at", "atd", "crond", "anacron", "crontab", "cron", "logrotate", "newsyslog",
		"tmpfiles", "systemd-tmpfiles", "e2fsck", "fsck", "tune2fs", "update-alternatives",
		"update-initramfs", "depmod", "ldconfig", "mandb", "makewhatis", "updatedb",
		"systemd", "systemd-journald", "systemd-logind", "systemd-udevd",
		"systemd-networkd", "systemd-resolved", "sshd", "dbus-daemon", "dbus-broker",
		"polkitd", "networkmanager", "wpa_supplicant", "avahi-daemon",
		"top", "htop", "unattended-upgr", "unattended-upgrade", "apt-check", "apt-get",
		"apt", "dpkg", "update-notifier", "needrestart",
		"cups", "cupsd", "bluetoothd", "rsyslogd", "syslogd", "journald",
		"tini", "containerd", "container-shim-runc-v2", "runc",
		"sftp-server",
		"cloud-id", "cloud-init", "cnf-update-db", "50-motd-news", "update-motd",
		"update-motd-apd", "apt.systemd.daily", "systemd-timesyncd",
		"zip", "unzip", "bash", "sh", "dash", "apt-helper",
	}
	m := make(map[string]struct{}, len(names))
	for _, n := range names {
		m[n] = struct{}{}
	}
	return m
}()

// isGlobalSafeToolName indica utilidades de mantenimiento que no deben incluirse en
// process_names del heartbeat. Equivalente a isGlobalSafeProcessName del backend.
func isGlobalSafeToolName(name string) bool {
	name = strings.TrimSpace(strings.ToLower(name))
	if name == "" {
		return false
	}
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	if _, ok := globalSafeToolNames[name]; ok {
		return true
	}
	if len(name) == linuxTaskCommLen {
		for safe := range globalSafeToolNames {
			if len(safe) > linuxTaskCommLen && strings.HasPrefix(safe, name) {
				return true
			}
		}
	}
	return false
}

func uniqueSortedProcessNames(list []ProcessTelemetry) []string {
	set := make(map[string]struct{}, len(list))
	for _, p := range list {
		n := strings.TrimSpace(p.Name)
		if n == "" {
			continue
		}
		if isKernelThreadByName(n) {
			continue
		}
		if isGlobalSafeToolName(n) {
			continue
		}
		set[n] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// securityHeartbeatURLFromIngest deriva el endpoint de heartbeat respetando
// el modo (legacy o consolidado) de la URL de ingesta. Ver endpoint_paths.go.
func securityHeartbeatURLFromIngest(ingestURL string) string {
	return derivedEndpoint(ingestURL, pathConsolidatedHeartbeat)
}

// securityInventoryURLFromIngest deriva el endpoint de inventario (Capa 1).
func securityInventoryURLFromIngest(ingestURL string) string {
	return derivedEndpoint(ingestURL, pathConsolidatedInventory)
}

// sendSecurityInventory envía inventario estructural (best-effort, sin buffer local).
// Reintenta hasta 3 veces (5 s entre intentos) solo ante fallos de red o HTTP 5xx.
func sendSecurityInventory(ctx context.Context, ingestURL, apiKey string, payload AgentSecurityInventoryPayload) (int, error) {
	payload.HardwareID = strings.TrimSpace(payload.HardwareID)
	if payload.HardwareID == "" {
		return 0, errors.New("hardware_id vacío en inventario")
	}
	if strings.TrimSpace(payload.CapturedAt) == "" {
		payload.CapturedAt = time.Now().UTC().Format(time.RFC3339)
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	url := securityInventoryURLFromIngest(ingestURL)
	var lastStatus int
	err = retrySecurityExponential(ctx, func() error {
		status, postErr := postSecurityJSONOnce(ctx, securityHTTPClient, url, apiKey, data)
		lastStatus = status
		return postErr
	})
	return lastStatus, err
}

func postSecurityJSONOnce(ctx context.Context, client *http.Client, url, apiKey string, data []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return 0, err
	}
	applyArxontOutHeaders(req, apiKey, "")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSuccessResponseBodyBytes))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return resp.StatusCode, newHTTPStatusError(resp.StatusCode, "security POST status=%d body=%s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return resp.StatusCode, nil
}

// sendSecurityHeartbeat envía un POST best-effort sin buffer local.
//
// Reintentos via `retrySecurityExponential` (Bloque C #17): hasta
// `securityExponentialMaxAttempts` (5) con backoff 1s→2s→4s→8s→16s
// (cap 60s). Se reintenta solo ante fallos de red o status 5xx /
// 408 / 429; 4xx (401/403/404) cortan inmediatamente para no quemar
// tokens contra el backend.
func sendSecurityHeartbeat(ctx context.Context, ingestURL, apiKey string, snap Snapshot, netAccum *securityHeartbeatNetAccum) (int, error) {
	if netAccum == nil {
		netAccum = &securityHeartbeatNetAccum{}
	}
	drx, dtx := netAccum.consumeDeltas(snap.NetworkRxBytes, snap.NetworkTxBytes)
	body := agentSecurityHeartbeatPayload{
		HardwareID:       strings.TrimSpace(snap.HardwareID),
		CapturedAt:       snap.CapturedAt.UTC(),
		ProcessNames:     uniqueSortedProcessNames(snap.ProcessesList),
		NetworkRxBytes:   drx,
		NetworkTxBytes:   dtx,
		CPUAvgPercent:    snap.CPUUsagePercent,
		CPUMaxPercent:    snap.CPUUsagePercent,
		EnergySourceType: strings.TrimSpace(snap.EnergySourceType),
		PowerWattsAvg:    snap.PowerWatts,
	}
	if body.CapturedAt.IsZero() {
		body.CapturedAt = time.Now().UTC()
	}
	if body.HardwareID == "" {
		return 0, errors.New("hardware_id vacío en snapshot")
	}
	// process_names puede ir vacío en hosts nuevos sin eBPF/gopsutil aún; el backend
	// registra el heartbeat y marca “sin procesos conocidos” hasta el primer lote útil.
	data, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	url := securityHeartbeatURLFromIngest(ingestURL)
	var lastStatus int
	err = retrySecurityExponential(ctx, func() error {
		status, postErr := postSecurityHeartbeatOnce(ctx, securityHTTPClient, url, apiKey, data)
		lastStatus = status
		return postErr
	})
	if err != nil {
		logWarn("security_heartbeat", "heartbeat de seguridad falló tras reintentos", map[string]any{
			"http_status": lastStatus,
			"error":       err.Error(),
			"attempts":    securityExponentialMaxAttempts,
		})
		return lastStatus, err
	}
	return lastStatus, nil
}

func postSecurityHeartbeatOnce(ctx context.Context, client *http.Client, url, apiKey string, data []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return 0, err
	}
	applyArxontOutHeaders(req, apiKey, "")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSuccessResponseBodyBytes))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return resp.StatusCode, newHTTPStatusError(resp.StatusCode, "security POST status=%d body=%s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxSuccessResponseBodyBytes))
	var parsed agentSecurityHeartbeatResponse
	if len(raw) > 0 && json.Valid(raw) {
		_ = json.Unmarshal(raw, &parsed)
	}
	if len(parsed.NewProcessesDetected) > 0 {
		logInfo("security_heartbeat", "procesos nuevos detectados en backend", map[string]any{
			"new_processes_detected": parsed.NewProcessesDetected,
			"alerts_created":         parsed.AlertsCreated,
			"acknowledged":           parsed.Acknowledged,
		})
	} else {
		logDebug("security_heartbeat", "heartbeat de seguridad enviado", map[string]any{
			"acknowledged": parsed.Acknowledged,
			"reason":       parsed.Reason,
		})
	}
	return resp.StatusCode, nil
}

func registerHost(ctx context.Context, ingestURL, apiKey string, snapshot Snapshot) RegisterHostResult {
	// derivedEndpoint elige /api/v1/agent/register (consolidado) o
	// /api/v1/hosts/register (legacy) según el formato de ingestURL. El
	// backend acepta ambas (PR-1.4B).
	registerURL := derivedEndpoint(ingestURL, pathConsolidatedRegister)
	payload := registerHostRequest{
		HardwareID:     strings.TrimSpace(snapshot.HardwareID),
		ServerID:       strings.TrimSpace(snapshot.ServerID),
		OS:             strings.TrimSpace(snapshot.OS),
		Architecture:   strings.TrimSpace(snapshot.Architecture),
		CPUModel:       strings.TrimSpace(snapshot.CPUModel),
		HardwareVendor: strings.TrimSpace(snapshot.HardwareVendor),
		CloudProvider:  strings.TrimSpace(snapshot.CloudProvider),
		CloudRegion:    strings.TrimSpace(snapshot.CloudRegion),
		InstanceType:   strings.TrimSpace(snapshot.InstanceType),
		DetectedVirtualization: strings.TrimSpace(snapshot.DetectedVirtualization),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return RegisterHostResult{Err: err}
	}

	var lastStatus int
	var lastErr error
	backoff := retryInitial
	for attempt := 0; attempt < retryMaxAttempts; attempt++ {
		if attempt > 0 {
			// Aplicar jitter ±registerJitterFraction al backoff para que,
			// si N hosts caen simultáneamente y reintentan al volver el
			// backend, sus reintentos queden desfasados en el tiempo.
			// Sin esto, todos golpean al backend con la misma cadencia
			// 0.5 → 1 → 2 → 4 s y producen "thundering herd". Bloque C #18.
			sleepFor := applyBackoffJitter(backoff, registerJitterFraction)
			logWarn("http_retry", "reintento de registro de host", map[string]any{
				"attempt":     attempt + 1,
				"backoff_ms":  sleepFor.Milliseconds(),
				"jittered":    true,
				"last_status": lastStatus,
				"error":       errString(lastErr),
			})
			if err := sleepCtx(ctx, sleepFor); err != nil {
				return RegisterHostResult{StatusCode: lastStatus, Err: err}
			}
			if next := time.Duration(float64(backoff) * 2); next > retryMaxWait {
				backoff = retryMaxWait
			} else {
				backoff = next
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, registerURL, bytes.NewReader(body))
		if err != nil {
			return RegisterHostResult{Err: err}
		}
		applyArxontOutHeaders(req, apiKey, "")

		resp, err := httpClient.Do(req)
		if err != nil {
			lastErr = err
			lastStatus = 0
			if !shouldRetryRegisterHTTP(0, err) || attempt == retryMaxAttempts-1 {
				return RegisterHostResult{StatusCode: 0, Err: err}
			}
			continue
		}

		lastStatus = resp.StatusCode
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			retryAfter := retryAfterFromHeader(resp.Header)
			b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusForbidden {
				var denied ingestAPIResult
				if len(b) > 0 && json.Valid(b) {
					_ = json.Unmarshal(b, &denied)
				}
				if denied.Reason == "host_limit_reached" {
					return RegisterHostResult{StatusCode: resp.StatusCode, Err: errRegisterHostLimitReached}
				}
			}
			lastErr = &postHTTPError{
				status:     resp.StatusCode,
				body:       strings.TrimSpace(string(b)),
				retryAfter: retryAfter,
			}
			if !shouldRetryRegisterHTTP(resp.StatusCode, lastErr) || attempt == retryMaxAttempts-1 {
				return RegisterHostResult{StatusCode: resp.StatusCode, Err: lastErr}
			}
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxSuccessResponseBodyBytes))
		_ = resp.Body.Close()
		var parsed registerHostResponse
		if len(raw) > 0 && json.Valid(raw) {
			_ = json.Unmarshal(raw, &parsed)
		}
		if isAgentDecommissionPolicy(parsed.AgentPolicy) {
			return RegisterHostResult{
				StatusCode: resp.StatusCode,
				HostID:     parsed.HostID,
				Err: &registerDecommissionError{
					hostID:     parsed.HostID,
					retryAfter: decommissionRetryDuration(parsed.RetryAfterSec),
				},
			}
		}
		return RegisterHostResult{
			StatusCode:        resp.StatusCode,
			OrgAPIKey:         strings.TrimSpace(parsed.OrgAPIKey),
			HostID:            parsed.HostID,
			RegisterKind:      strings.TrimSpace(parsed.RegisterKind),
			SupersededHostIDs: parsed.SupersededHostIDs,
		}
	}
	return RegisterHostResult{StatusCode: lastStatus, Err: lastErr}
}

type registerDecommissionError struct {
	hostID     int64
	retryAfter time.Duration
}

func (e *registerDecommissionError) Error() string {
	return errRegisterDecommissioned.Error()
}

func refreshTokenURLFromIngest(ingestURL string) string {
	return derivedEndpoint(ingestURL, pathConsolidatedRefreshToken)
}

func requestTokenRefresh(ctx context.Context, ingestURL, currentToken, hardwareID string) (string, error) {
	reqBody := refreshTokenRequest{HardwareID: strings.TrimSpace(hardwareID)}
	data, err := json.Marshal(reqBody)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, refreshTokenURLFromIngest(ingestURL), bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	applyArxontOutHeaders(req, currentToken, "")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSuccessResponseBodyBytes))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return "", fmt.Errorf("refresh token status=%d body=%s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxSuccessResponseBodyBytes))
	var out refreshTokenResponse
	if len(raw) > 0 && json.Valid(raw) {
		_ = json.Unmarshal(raw, &out)
	}
	newToken := strings.TrimSpace(out.OrgAPIKey)
	if newToken == "" {
		return "", errors.New("refresh token sin org_api_key")
	}
	return newToken, nil
}

// tryReregisterForPrimaryToken vuelve a registrar el host con la credencial actual
// (típicamente enrollment) para obtener org_api_key tras 401 en ingest.
// Rompe el deadlock P-44: registration.json presente + token enrollment en env.
// No borra registration.json hasta confirmar register+primary: si el enrollment
// fue rotado o es inválido, el marcador en disco se conserva.
func tryReregisterForPrimaryToken(ctx context.Context, ingestURL string, tokenMgr *agentTokenManager, hardwareID string, registered *bool, snapshot Snapshot) (bool, error) {
	if tokenMgr == nil || strings.TrimSpace(hardwareID) == "" {
		return false, errors.New("re-register sin contexto suficiente")
	}
	reg := registerHost(ctx, ingestURL, tokenMgr.currentToken(), snapshot)
	if reg.Err != nil {
		return false, reg.Err
	}
	if strings.TrimSpace(reg.OrgAPIKey) == "" {
		return false, fmt.Errorf("register sin org_api_key (status=%d)", reg.StatusCode)
	}
	if err := tokenMgr.setTokenAndPersist(reg.OrgAPIKey); err != nil {
		return false, err
	}
	if saveErr := saveAgentRegistrationState(hardwareID, reg.HostID); saveErr != nil {
		logWarn("host_register", "re-register OK pero no se persistió registration.json", map[string]any{
			"hardware_id": hardwareID, "error": saveErr.Error(),
		})
	}
	if registered != nil {
		*registered = true
	}
	logInfo("auth_reregister", "credencial primary obtenida tras 401 en ingest", map[string]any{
		"hardware_id": hardwareID, "host_id": reg.HostID, "http_status": reg.StatusCode,
		"register_kind": reg.RegisterKind,
	})
	return true, nil
}

func maybeRefreshAgentToken(ctx context.Context, ingestURL string, tokenMgr *agentTokenManager, hardwareID string) (bool, error) {
	if tokenMgr == nil || strings.TrimSpace(hardwareID) == "" {
		return false, errors.New("refresh token sin contexto suficiente")
	}
	if !tokenMgr.shouldAttemptRefresh(time.Now().UTC()) {
		return false, errors.New("refresh token limitado por rate limit (1/h)")
	}
	currentToken := tokenMgr.currentToken()
	newToken, err := requestTokenRefresh(ctx, ingestURL, currentToken, hardwareID)
	if err != nil {
		return false, err
	}
	if err := tokenMgr.setTokenAndPersist(newToken); err != nil {
		return false, err
	}
	slog.Info("credencial permanente recibida y guardada tras registro",
		"cred_masked", maskTokenForLog(newToken),
		"os", runtime.GOOS)
	return true, nil
}

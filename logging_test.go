// logging_test.go — Tests de MESSAGE_ID estable + rate-limit por
// evento (Bloque F #30 y #31).
package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

// captureLogs reemplaza temporalmente el encoder global por uno que
// escribe a un buffer; devuelve el buffer y una función de restore.
// Necesario porque el resto de tests no aíslan stdout.
func captureLogs(t *testing.T) (*bytes.Buffer, func()) {
	t.Helper()
	buf := &bytes.Buffer{}
	jsonLogMu.Lock()
	defer jsonLogMu.Unlock()
	orig := jsonLogEnc
	jsonLogEnc = json.NewEncoder(buf)
	jsonLogEnc.SetEscapeHTML(false)
	return buf, func() {
		jsonLogMu.Lock()
		defer jsonLogMu.Unlock()
		jsonLogEnc = orig
	}
}

func parseLogs(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	out := make([]map[string]any, 0, len(lines))
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid JSON line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func TestMessageIDFor_DeterministicAndUnique(t *testing.T) {
	t.Parallel()
	id1 := messageIDFor("buffer_remote_fs")
	id2 := messageIDFor("buffer_remote_fs")
	if id1 != id2 {
		t.Fatal("messageIDFor no es determinístico para el mismo event")
	}
	idOther := messageIDFor("clock_skew_detected")
	if id1 == idOther {
		t.Fatal("events distintos deberían tener message_id distinto")
	}
	// Formato systemd: 32 chars hex (16 bytes).
	if len(id1) != 32 {
		t.Fatalf("message_id debe tener 32 chars hex (formato systemd), got %d", len(id1))
	}
}

func TestMessageIDFor_EmptyEventFallsBackToUnspecified(t *testing.T) {
	t.Parallel()
	got := messageIDFor("")
	want := messageIDFor("unspecified")
	if got != want {
		t.Fatalf("event vacío debería caer a 'unspecified': got %q want %q", got, want)
	}
}

func TestLogJSON_IncludesMessageID(t *testing.T) {
	resetLogRateLimiterForTest()
	buf, restore := captureLogs(t)
	defer restore()

	logInfo("test_event_30", "hello world", nil)

	recs := parseLogs(t, buf)
	if len(recs) != 1 {
		t.Fatalf("got %d logs want 1", len(recs))
	}
	if mid, ok := recs[0]["message_id"].(string); !ok || mid == "" {
		t.Fatal("log no incluyó message_id")
	}
	if recs[0]["event"] != "test_event_30" {
		t.Fatalf("event mismatch: %v", recs[0]["event"])
	}
}

func TestLogJSON_RateLimited_DropsAndReports(t *testing.T) {
	resetLogRateLimiterForTest()
	buf, restore := captureLogs(t)
	defer restore()

	// Emitir más de `logRateLimitMaxPerWindow + logRateLimitReportEveryNDrops`
	// para garantizar al menos 1 resumen.
	total := logRateLimitMaxPerWindow + logRateLimitReportEveryNDrops + 5
	for i := 0; i < total; i++ {
		logWarn("flood_event", "spam", nil)
	}

	recs := parseLogs(t, buf)
	// Primeros `logRateLimitMaxPerWindow` deberían haber pasado.
	emitted := 0
	suppressed := 0
	for _, r := range recs {
		switch r["event"] {
		case "flood_event":
			emitted++
		case "log_rate_limited":
			suppressed++
		}
	}
	if emitted != logRateLimitMaxPerWindow {
		t.Fatalf("emitidos=%d want %d", emitted, logRateLimitMaxPerWindow)
	}
	if suppressed < 1 {
		t.Fatal("debería haber al menos 1 resumen 'log_rate_limited'")
	}
}

func TestLogJSON_FatalBypassesRateLimit(t *testing.T) {
	resetLogRateLimiterForTest()
	buf, restore := captureLogs(t)
	defer restore()

	// Llenar el bucket primero.
	for i := 0; i < logRateLimitMaxPerWindow; i++ {
		logWarn("fatal_bypass_test", "fill", nil)
	}
	// Un Warn extra estaría rate-limited.
	logWarn("fatal_bypass_test", "should be dropped", nil)
	// Pero un Fatal debería pasar igualmente. Como logFatal llama
	// os.Exit, NO podemos invocarlo aquí; usamos directamente logJSON.
	writeLogRecord("fatal", "critical via writeLogRecord", "fatal_bypass_test", nil)

	recs := parseLogs(t, buf)
	fatalCount := 0
	for _, r := range recs {
		if r["level"] == "fatal" {
			fatalCount++
		}
	}
	if fatalCount != 1 {
		t.Fatalf("fatal levels = %d want 1 (writeLogRecord debe escribir siempre)", fatalCount)
	}
}

func TestLogJSON_DifferentEventsHaveSeparateBuckets(t *testing.T) {
	resetLogRateLimiterForTest()
	buf, restore := captureLogs(t)
	defer restore()

	// Llenar bucket de event A.
	for i := 0; i < logRateLimitMaxPerWindow; i++ {
		logWarn("event_A_bucket", "fill", nil)
	}
	// Event B debería estar virgen y pasar normalmente.
	logWarn("event_B_bucket", "should pass", nil)

	recs := parseLogs(t, buf)
	bCount := 0
	for _, r := range recs {
		if r["event"] == "event_B_bucket" {
			bCount++
		}
	}
	if bCount != 1 {
		t.Fatalf("event B count=%d want 1 (bucket separado)", bCount)
	}
}

func TestLogJSON_ConcurrentSafe(t *testing.T) {
	resetLogRateLimiterForTest()
	_, restore := captureLogs(t)
	defer restore()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				logInfo("concurrent_event", "stress", map[string]any{"g": g, "i": i})
			}
		}(g)
	}
	wg.Wait()
	// Sólo verificamos que no haya panic / deadlock. El número exacto
	// depende del rate-limit; no nos importa aquí.
}

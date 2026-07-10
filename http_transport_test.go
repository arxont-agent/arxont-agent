package main

import (
	"crypto/tls"
	"net/http"
	"strings"
	"testing"
)

// TestUserAgentString verifica el formato estable del User-Agent.
// El SecOps del cliente debe poder filtrar por prefijo "ArxontAgent/" en su
// firewall: si el formato cambia, los acuerdos B2B se rompen.
func TestUserAgentString(t *testing.T) {
	ua := userAgentString()
	if !strings.HasPrefix(ua, "ArxontAgent/") {
		t.Fatalf("user agent debe empezar por ArxontAgent/, got=%q", ua)
	}
	if !strings.Contains(ua, "(") || !strings.Contains(ua, "/") || !strings.Contains(ua, ")") {
		t.Fatalf("user agent debe incluir (<os>/<arch>), got=%q", ua)
	}
}

// TestUserAgentString_fallback_dev verifica que cuando AgentVersion está vacío
// el User-Agent dice "dev" en lugar de "ArxontAgent/ (..)" — esto es importante
// para detectar binarios sin ldflags en producción y diferenciarlos en logs.
func TestUserAgentString_fallback_dev(t *testing.T) {
	prev := AgentVersion
	AgentVersion = ""
	t.Cleanup(func() { AgentVersion = prev })

	ua := userAgentString()
	if !strings.HasPrefix(ua, "ArxontAgent/dev ") {
		t.Fatalf("fallback dev esperado, got=%q", ua)
	}
}

// TestNgrokSkipBrowserEnabled_defaultOff verifica que en producción
// (sin variable de entorno) el header ngrok-skip-browser-warning NO se envía.
// Header inusual = ruido sospechoso en WAFs corporativos.
func TestNgrokSkipBrowserEnabled_defaultOff(t *testing.T) {
	t.Setenv(ngrokSkipBrowserEnvVar, "")
	if ngrokSkipBrowserEnabled() {
		t.Fatal("ngrok-skip header debería estar OFF por defecto en producción")
	}
}

// TestNgrokSkipBrowserEnabled_explicitOn verifica que el header se envía
// solo cuando ARXONT_NGROK_SKIP está explícitamente activo.
func TestNgrokSkipBrowserEnabled_explicitOn(t *testing.T) {
	for _, v := range []string{"1", "true", "yes", "on"} {
		t.Setenv(ngrokSkipBrowserEnvVar, v)
		if !ngrokSkipBrowserEnabled() {
			t.Fatalf("ngrok-skip header debería activarse con valor %q", v)
		}
	}
}

// TestApplyArxontOutHeaders_userAgentAndNgrok verifica que applyArxontOutHeaders:
//   - Siempre añade User-Agent identificable.
//   - NO añade ngrok-skip-browser-warning en producción (default).
//   - Sí lo añade cuando ARXONT_NGROK_SKIP=1 (modo dev).
func TestApplyArxontOutHeaders_userAgentAndNgrok(t *testing.T) {
	t.Setenv(ngrokSkipBrowserEnvVar, "")
	req, err := http.NewRequest(http.MethodPost, "https://example.test/api/ingest", nil)
	if err != nil {
		t.Fatal(err)
	}
	applyArxontOutHeaders(req, "secret-key", "req-123")

	if got := req.Header.Get("User-Agent"); !strings.HasPrefix(got, "ArxontAgent/") {
		t.Fatalf("falta User-Agent identificable, got=%q", got)
	}
	if got := req.Header.Get(headerNgrokSkipBrowser); got != "" {
		t.Fatalf("ngrok-skip no debería enviarse en producción, got=%q", got)
	}
	if got := req.Header.Get("X-Arxont-Key"); got != "secret-key" {
		t.Fatalf("X-Arxont-Key=%q", got)
	}
	if got := req.Header.Get("X-Arxont-Request-ID"); got != "req-123" {
		t.Fatalf("X-Arxont-Request-ID=%q", got)
	}

	// Ahora con ngrok activado.
	t.Setenv(ngrokSkipBrowserEnvVar, "1")
	req2, _ := http.NewRequest(http.MethodPost, "https://example.test/api/ingest", nil)
	applyArxontOutHeaders(req2, "k", "")
	if got := req2.Header.Get(headerNgrokSkipBrowser); got != "true" {
		t.Fatalf("ngrok-skip debe estar activo con ARXONT_NGROK_SKIP=1, got=%q", got)
	}
}

// TestBuildHTTPTransport_TLSMinVersion confirma que todos los transports del
// agente exigen TLS 1.2 como mínimo. TLS 1.0/1.1 están deprecated y muchos
// auditores (SOC2, ISO 27001, NIS2) lo flaggean como hallazgo crítico.
func TestBuildHTTPTransport_TLSMinVersion(t *testing.T) {
	for name, opts := range map[string]httpTransportOptions{
		"ingest":     defaultIngestTransportOptions(),
		"autoupdate": defaultAutoupdateTransportOptions(),
	} {
		tr := buildHTTPTransport(opts)
		if tr.TLSClientConfig == nil {
			t.Fatalf("[%s] TLSClientConfig nil — política TLS no aplicada", name)
		}
		if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Fatalf("[%s] MinVersion=%v want VersionTLS12", name, tr.TLSClientConfig.MinVersion)
		}
		if tr.TLSClientConfig.InsecureSkipVerify {
			t.Fatalf("[%s] InsecureSkipVerify=true — política rota", name)
		}
		if tr.Proxy == nil {
			t.Fatalf("[%s] Proxy=nil — agente perdería respeto a HTTP_PROXY corporativo", name)
		}
	}
}

// TestHTTPClient_usesHardenedTransport verifica que httpClient y
// securityHTTPClient comparten la política TLS mínima.
func TestHTTPClient_usesHardenedTransport(t *testing.T) {
	for name, c := range map[string]*http.Client{
		"httpClient":           httpClient,
		"securityHTTPClient":   securityHTTPClient,
		"autoupdateHTTPClient": autoupdateHTTPClient,
	} {
		tr, ok := c.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("[%s] transport no es *http.Transport, es %T", name, c.Transport)
		}
		if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Fatalf("[%s] TLS MinVersion no aplicada", name)
		}
	}
}

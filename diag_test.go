package main

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// findCheck devuelve el primer check con el nombre indicado o nil.
func findCheck(report diagReport, name string) *diagCheck {
	for i := range report.Checks {
		if report.Checks[i].Name == name {
			return &report.Checks[i]
		}
	}
	return nil
}

// TestRunDiag_okPath valida el camino feliz: servidor con TLS, sin SSL
// Inspection, token vacío (auth_probe skip).
func TestRunDiag_okPath(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Cargamos el cert autofirmado del servidor como CA del agente.
	dir := t.TempDir()
	pemPath := filepath.Join(dir, "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(pemPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	withTestBundle(t, pemPath)

	report := runDiag(context.Background(), srv.URL, "")
	if report.Overall != "ok" {
		t.Fatalf("overall=%q report=%+v", report.Overall, report)
	}
	if !report.CABundleLoaded {
		t.Fatal("ca_bundle_loaded debe ser true cuando withTestBundle inyecta un PEM válido")
	}
	if report.EndpointMode != "legacy" && report.EndpointMode != "consolidated" {
		t.Fatalf("endpoint_mode inválido: %q", report.EndpointMode)
	}
	for _, c := range report.Checks {
		if c.Status == "fail" {
			t.Errorf("check %q falló inesperadamente: %+v", c.Name, c)
		}
	}
}

// TestRunDiag_detectsSSLInspection simula el escenario B2B más común sin
// configuración: SSL Inspection (servidor con cert autofirmado) y agente
// SIN ARXONT_CA_BUNDLE. El check `tls_handshake` debe fallar con un hint
// que mencione ARXONT_CA_BUNDLE para que el operador lo configure.
func TestRunDiag_detectsSSLInspection(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	withTestBundle(t, "") // explícitamente sin bundle

	report := runDiag(context.Background(), srv.URL, "")
	if report.Overall != "fail" {
		t.Fatalf("esperaba fail por TLS sin CA, got=%q", report.Overall)
	}
	tlsCheck := findCheck(report, "tls_handshake")
	if tlsCheck == nil || tlsCheck.Status != "fail" {
		t.Fatalf("tls_handshake debió fallar: %+v", tlsCheck)
	}
	if !strings.Contains(tlsCheck.Hint, "ARXONT_CA_BUNDLE") {
		t.Errorf("hint debe mencionar ARXONT_CA_BUNDLE, got=%q", tlsCheck.Hint)
	}
}

// TestRunDiag_detectsDNSFailure simula un hostname inexistente para
// confirmar que el check de DNS produce un mensaje útil para SecOps.
func TestRunDiag_detectsDNSFailure(t *testing.T) {
	report := runDiag(context.Background(), "https://this-host-must-not-resolve-arxont-test.invalid/api/v1/agent/ingest", "")
	if report.Overall != "fail" {
		t.Fatalf("overall debe ser fail con DNS inválido, got=%+v", report)
	}
	dns := findCheck(report, "dns_resolve")
	if dns == nil || dns.Status != "fail" {
		t.Fatalf("dns_resolve debió fallar: %+v", dns)
	}
	if !strings.Contains(dns.Hint, "DNS") {
		t.Errorf("hint debe mencionar DNS, got=%q", dns.Hint)
	}
}

// TestRunDiag_authProbeFails simula token rechazado por el backend (401).
// El check auth_probe debe distinguirlo de un fallo de red.
func TestRunDiag_authProbeFails(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Arxont-Key") != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Inyectamos el cert del servidor para que TLS pase.
	dir := t.TempDir()
	pemPath := filepath.Join(dir, "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(pemPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	withTestBundle(t, pemPath)

	report := runDiag(context.Background(), srv.URL, "rotated-token")
	if report.Overall != "fail" {
		t.Fatalf("overall debe ser fail por auth_probe, got=%+v", report)
	}
	auth := findCheck(report, "auth_probe")
	if auth == nil || auth.Status != "fail" {
		t.Fatalf("auth_probe debió fallar con 401: %+v", auth)
	}
	// Hint usa "Token" con mayúscula al inicio de frase; comparamos lowercase.
	if !strings.Contains(strings.ToLower(auth.Hint), "token") {
		t.Errorf("hint debe mencionar token rechazado, got=%q", auth.Hint)
	}
}

// TestRunDiag_rejectsPlainHTTP confirma que el comando aplica la misma
// política TLS que el agente: http:// fall a https_scheme.
func TestRunDiag_rejectsPlainHTTP(t *testing.T) {
	report := runDiag(context.Background(), "http://example.test/api/v1/agent/ingest", "")
	if report.Overall != "fail" {
		t.Fatalf("debe fallar por http://, got=%+v", report)
	}
	c := findCheck(report, "https_scheme")
	if c == nil || c.Status != "fail" {
		t.Fatalf("https_scheme debió fallar: %+v", c)
	}
}

// TestRunDiag_emptyURL valida el manejo de input vacío sin panic.
func TestRunDiag_emptyURL(t *testing.T) {
	report := runDiag(context.Background(), "", "")
	if report.Overall != "fail" {
		t.Fatalf("URL vacía debe fallar, got=%+v", report)
	}
	if c := findCheck(report, "url_parse"); c == nil || c.Status != "fail" {
		t.Fatalf("url_parse debió fallar: %+v", c)
	}
}


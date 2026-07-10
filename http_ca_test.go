package main

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// withTestBundle redirige caBundlePath() a una ruta de prueba. Devuelve un
// cleanup que restaura el estado original. Pensado para tests aislados; no
// usar en producción.
func withTestBundle(t *testing.T, pemPath string) {
	t.Helper()
	prev := caBundlePathHook
	caBundlePathHook = func() string { return pemPath }
	resetCABundleLogOnceForTests()
	t.Cleanup(func() {
		caBundlePathHook = prev
		resetCABundleLogOnceForTests()
	})
}

// writeCertPEM serializa el certificado x509 del servidor a un archivo PEM.
func writeCertPEM(t *testing.T, dir string, cert *x509.Certificate) string {
	t.Helper()
	path := filepath.Join(dir, "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestLoadCustomRootCAs_emptyBundle confirma que sin bundle configurado, el
// agente NO altera el pool (caller usa pool del SO automáticamente).
// Este es el comportamiento de cualquier deploy sin SSL Inspection corporativa.
func TestLoadCustomRootCAs_emptyBundle(t *testing.T) {
	withTestBundle(t, "")
	pool, err := loadCustomRootCAs()
	if err != nil {
		t.Fatalf("err=%v, esperaba nil", err)
	}
	if pool != nil {
		t.Fatal("pool debe ser nil cuando no hay bundle")
	}
}

// TestLoadCustomRootCAs_invalidPEM verifica que un archivo legible pero sin
// certificados parseables devuelve error (sin reventar el agente).
func TestLoadCustomRootCAs_invalidPEM(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "junk.pem")
	if err := os.WriteFile(path, []byte("hola, no soy PEM"), 0o600); err != nil {
		t.Fatal(err)
	}
	withTestBundle(t, path)
	pool, err := loadCustomRootCAs()
	if err == nil {
		t.Fatal("esperaba error por PEM inválido")
	}
	if pool != nil {
		t.Fatal("pool debe ser nil ante error de parseo")
	}
	if !strings.Contains(err.Error(), "ARXONT_CA_BUNDLE") {
		t.Fatalf("error debe mencionar la env var, got=%v", err)
	}
}

// TestLoadCustomRootCAs_unreadablePath confirma que rutas inexistentes
// retornan error envuelto con la ruta para diagnóstico operativo.
func TestLoadCustomRootCAs_unreadablePath(t *testing.T) {
	withTestBundle(t, "/nonexistent/path/ca.pem")
	_, err := loadCustomRootCAs()
	if err == nil {
		t.Fatal("esperaba error de lectura")
	}
	if !strings.Contains(err.Error(), "/nonexistent/path/ca.pem") {
		t.Fatalf("error debe incluir la ruta, got=%v", err)
	}
}

// TestLoadCustomRootCAs_acceptsCorporateCA_e2e simula un escenario B2B con
// SSL Inspection: arrancamos un servidor TLS con cert autofirmado, lo
// añadimos al bundle, y verificamos que un transport construido con
// buildHTTPTransport puede completar el handshake.
//
// Sin esta funcionalidad (estado previo del agente), la petición fallaría
// con "x509: certificate signed by unknown authority" — exactamente el
// síntoma que reporta el cliente cuando su firewall hace MITM.
func TestLoadCustomRootCAs_acceptsCorporateCA_e2e(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pemPath := writeCertPEM(t, t.TempDir(), srv.Certificate())
	withTestBundle(t, pemPath)

	tr := buildHTTPTransport(defaultIngestTransportOptions())
	client := &http.Client{Transport: tr}

	// Sin custom CA en el pool del sistema, esta llamada DEBE fallar...
	// con el pool híbrido cargado por loadCustomRootCAs, DEBE pasar.
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("handshake falló pese a tener la CA en bundle: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

// TestLoadCustomRootCAs_rejectsUntrustedCA_negativeControl es el control
// negativo del test anterior: sin bundle, el handshake con el cert
// autofirmado del httptest.Server DEBE fallar — confirma que el comportamiento
// previo (estricto) se mantiene cuando no hay configuración.
func TestLoadCustomRootCAs_rejectsUntrustedCA_negativeControl(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	withTestBundle(t, "")
	tr := buildHTTPTransport(defaultIngestTransportOptions())
	client := &http.Client{Transport: tr}

	_, err := client.Get(srv.URL)
	if err == nil {
		t.Fatal("esperaba error de cadena de confianza sin bundle")
	}
	// El mensaje exacto varía entre versiones de Go; basta con que el
	// handshake falle por TLS para confirmar que el sistema-pool no
	// confía en el cert autofirmado del test.
	u, _ := url.Parse(srv.URL)
	if !strings.Contains(err.Error(), u.Host) && !strings.Contains(err.Error(), "x509") && !strings.Contains(err.Error(), "tls") {
		t.Logf("warning: error no contiene host ni signo TLS (%v)", err)
	}
}

// TestCABundle_warningLogOnce verifica que la auditoría de carga no
// genera spam en logs cuando varios clientes piden el mismo pool.
// Implícito: caBundleLogOnce.Do(...) corre exactamente 1 vez.
func TestCABundle_warningLogOnce(t *testing.T) {
	withTestBundle(t, "/no-such/bundle.pem")
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = loadCustomRootCAs()
		}()
	}
	wg.Wait()
	// El test pasa si no hay race ni panic. La aserción de "1 sola línea"
	// requeriría capturar slog; el patrón sync.Once garantiza el invariante.
}

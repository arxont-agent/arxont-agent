package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestBuildShowConfigReport_consolidatedMode valida que al pasar una URL
// con el prefijo nuevo, el reporte deriva TODOS los endpoints bajo el
// prefijo consolidado y marca `endpoint_mode=consolidated`.
func TestBuildShowConfigReport_consolidatedMode(t *testing.T) {
	t.Setenv("ARXONT_TOKEN", "tok-abc1234567890")
	t.Setenv("ARXONT_INGEST_URL", "")
	r := buildShowConfigReport(showConfigInput{
		IngestURLFlag: "https://arxont.com/api/v1/agent/ingest",
		Interval:      5 * time.Second,
	})
	if r.EndpointMode != "consolidated" {
		t.Fatalf("endpoint_mode=%q want consolidated", r.EndpointMode)
	}
	for name, want := range map[string]string{
		"register":   "https://arxont.com/api/v1/agent/register",
		"heartbeat":  "https://arxont.com/api/v1/agent/security-heartbeat",
		"inventory":  "https://arxont.com/api/v1/agent/security-inventory",
		"refresh":    "https://arxont.com/api/v1/agent/refresh-token",
		"version":    "https://arxont.com/api/v1/agent/version",
	} {
		got := map[string]string{
			"register":  r.RegisterURL,
			"heartbeat": r.HeartbeatURL,
			"inventory": r.InventoryURL,
			"refresh":   r.RefreshTokenURL,
			"version":   r.VersionURL,
		}[name]
		if got != want {
			t.Errorf("[%s] got=%q want=%q", name, got, want)
		}
	}
}

// TestBuildShowConfigReport_legacyMode confirma que un agente ya
// instalado (ARXONT_INGEST_URL=https://host/api/ingest) muestra
// `endpoint_mode=legacy` y los endpoints derivados respetan el modo legacy.
func TestBuildShowConfigReport_legacyMode(t *testing.T) {
	t.Setenv("ARXONT_TOKEN", "tok-legacy12345678")
	t.Setenv("ARXONT_INGEST_URL", "")
	r := buildShowConfigReport(showConfigInput{
		IngestURLFlag: "https://arxont.com/api/ingest",
		Interval:      5 * time.Second,
	})
	if r.EndpointMode != "legacy" {
		t.Fatalf("endpoint_mode=%q want legacy", r.EndpointMode)
	}
	if r.RegisterURL != "https://arxont.com/api/v1/hosts/register" {
		t.Errorf("register URL legacy incorrecta: %q", r.RegisterURL)
	}
}

// TestBuildShowConfigReport_tokenRedacted verifica que el token NUNCA aparece
// en el JSON tal cual. Este es el control de seguridad más crítico del
// comando: `--show-config` se ejecuta en tickets de soporte y debe ser
// copy-paste-safe.
func TestBuildShowConfigReport_tokenRedacted(t *testing.T) {
	secret := "supersecretkey-not-to-leak-1234567890"
	t.Setenv("ARXONT_TOKEN", secret)
	t.Setenv("ARXONT_INGEST_URL", "")
	r := buildShowConfigReport(showConfigInput{
		IngestURLFlag: "https://arxont.com/api/v1/agent/ingest",
		Interval:      5 * time.Second,
	})
	if !r.TokenPresent {
		t.Fatal("token_present debe ser true cuando se exporta ARXONT_TOKEN")
	}
	if r.TokenMasked == secret {
		t.Fatal("token_masked NO debe contener el secreto literal")
	}
	if strings.Contains(r.TokenMasked, "supersecretkey-not-to-leak") {
		t.Fatalf("token_masked filtra parte del secreto: %q", r.TokenMasked)
	}

	var buf bytes.Buffer
	if err := printShowConfigJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), secret) {
		t.Fatal("JSON de show-config contiene el secreto literal — ¡regresión de seguridad!")
	}
}

// TestBuildShowConfigReport_noTokenAvailable valida que cuando no hay token
// configurado el reporte indique token_present=false sin levantar error.
// El comando debe servir como diagnóstico ANTES del primer registro.
func TestBuildShowConfigReport_noTokenAvailable(t *testing.T) {
	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_KEY", "")
	t.Setenv("ARXONT_INGEST_URL", "")
	t.Setenv("ARXONT_ENV_FILE", filepath.Join(t.TempDir(), "no-such-env"))
	r := buildShowConfigReport(showConfigInput{
		IngestURLFlag: "https://arxont.com/api/v1/agent/ingest",
		Interval:      5 * time.Second,
	})
	if r.TokenPresent {
		t.Fatal("token_present debe ser false sin token")
	}
	if r.TokenMasked != "" {
		t.Fatalf("token_masked debe estar vacío: %q", r.TokenMasked)
	}
}

// TestBuildShowConfigReport_envFileDetection comprueba que el reporte
// indica correctamente la existencia del env file.
func TestBuildShowConfigReport_envFileDetection(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "env")
	if err := os.WriteFile(envPath, []byte("ARXONT_TOKEN=t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARXONT_TOKEN", "")
	t.Setenv("ARXONT_INGEST_URL", "")

	r := buildShowConfigReport(showConfigInput{
		IngestURLFlag: "https://arxont.com/api/v1/agent/ingest",
		EnvFileFlag:   envPath,
		Interval:      5 * time.Second,
	})
	if r.EnvFile != envPath {
		t.Fatalf("env_file=%q want=%q", r.EnvFile, envPath)
	}
	if !r.EnvFileExists {
		t.Fatal("env_file_exists debe ser true cuando el archivo existe")
	}
}

// TestBuildShowConfigReport_userAgentAndPlatform garantiza que el reporte
// incluye User-Agent y plataforma — datos clave para SecOps al crear
// reglas de firewall.
func TestBuildShowConfigReport_userAgentAndPlatform(t *testing.T) {
	t.Setenv("ARXONT_INGEST_URL", "https://arxont.com/api/v1/agent/ingest")
	r := buildShowConfigReport(showConfigInput{
		Interval: 5 * time.Second,
	})
	if !strings.HasPrefix(r.UserAgent, "ArxontAgent/") {
		t.Errorf("user_agent debe empezar por ArxontAgent/, got=%q", r.UserAgent)
	}
	if r.GoOS == "" || r.GoArch == "" {
		t.Errorf("goos/goarch vacíos: %+v", r)
	}
}

// TestPrintShowConfigJSON_stableShape verifica que el JSON contiene los
// campos esperados (sin secrets). Soporte hace `jq` sobre la salida; si
// los nombres cambian, los scripts se rompen.
func TestPrintShowConfigJSON_stableShape(t *testing.T) {
	t.Setenv("ARXONT_TOKEN", "abc12345xyz")
	r := buildShowConfigReport(showConfigInput{
		IngestURLFlag: "https://arxont.com/api/v1/agent/ingest",
		Interval:      5 * time.Second,
	})

	var buf bytes.Buffer
	if err := printShowConfigJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("salida no es JSON válido: %v", err)
	}
	for _, key := range []string{
		"version", "user_agent", "endpoint_mode", "ingest_url",
		"register_url", "heartbeat_url", "inventory_url",
		"refresh_token_url", "version_url", "token_present",
		"ngrok_skip_browser", "ca_bundle_loaded",
	} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("falta campo %q en el JSON", key)
		}
	}
	// El secret no puede estar.
	if v, ok := decoded["token_masked"].(string); ok && strings.Contains(v, "abc12345xyz") {
		t.Fatal("token_masked filtra valor literal")
	}
}

// TestFirstNonEmptyEnv valida el helper de proxy lookup case-insensitive.
func TestFirstNonEmptyEnv(t *testing.T) {
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("http_proxy", "http://lo:8080")
	if got := firstNonEmptyEnv("HTTP_PROXY", "http_proxy"); got != "http://lo:8080" {
		t.Fatalf("got=%q want=http://lo:8080", got)
	}
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("http_proxy", "")
	if got := firstNonEmptyEnv("HTTP_PROXY", "http_proxy"); got != "" {
		t.Fatalf("got=%q want=empty", got)
	}
}

// TestRunShowConfigCLI verifica el exit code 0 y que escribe JSON parseable
// (smoke test del entrypoint expuesto por main_runtime.go).
func TestRunShowConfigCLI(t *testing.T) {
	t.Setenv("ARXONT_TOKEN", "t")
	t.Setenv("ARXONT_INGEST_URL", "https://arxont.com/api/v1/agent/ingest")
	// runShowConfigCLI escribe a os.Stdout; capturamos vía pipe.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	origStdout := os.Stdout
	os.Stdout = w
	t.Cleanup(func() { os.Stdout = origStdout })

	codeCh := make(chan int, 1)
	go func() {
		codeCh <- runShowConfigCLI("", "", "", "", 5*time.Second, false)
		_ = w.Close()
	}()

	out, _ := readAll(r)
	if code := <-codeCh; code != 0 {
		t.Fatalf("exit_code=%d want 0; out=%s", code, string(out))
	}
	var decoded map[string]any
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("salida no es JSON: %v\n%s", err, string(out))
	}
}

// readAll lee hasta EOF desde un *os.File. Helper local para no añadir
// dependencias.
func readAll(f *os.File) ([]byte, error) {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 1024)
	for {
		n, err := f.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			return buf, nil
		}
	}
}

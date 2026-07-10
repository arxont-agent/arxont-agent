// show_config.go
//
// Comando `--show-config`: imprime la configuración efectiva del agente en
// JSON, redactando secretos. Pensado para troubleshooting de soporte de
// campo y para validar que `/etc/arxont/env`, flags y env vars están
// arrojando los valores esperados antes de un restart del servicio.
//
// Diseñado con dos principios:
//
//  1. NUNCA imprimir el token de ingesta tal cual. Solo presencia + máscara
//     (`token_present`, `token_masked`). Esto permite copy-paste seguro a
//     tickets de soporte.
//  2. Cero efectos colaterales: solo lectura. No abre buffer, no toca BD ni
//     envía paquetes. El operador puede invocarlo en un host de producción
//     sin riesgo.
//
// Salida (JSON, stdout):
//
//	{
//	  "version": "1.0.34",
//	  "user_agent": "ArxontAgent/1.0.34 (linux/amd64)",
//	  "endpoint_mode": "consolidated",
//	  "ingest_url": "https://arxont.com/api/v1/agent/ingest",
//	  "register_url": "https://arxont.com/api/v1/agent/register",
//	  "heartbeat_url": "https://arxont.com/api/v1/agent/security-heartbeat",
//	  "inventory_url": "https://arxont.com/api/v1/agent/security-inventory",
//	  "refresh_token_url": "https://arxont.com/api/v1/agent/refresh-token",
//	  "version_url": "https://arxont.com/api/v1/agent/version",
//	  "mode": "auditoria",
//	  "interval": "5s",
//	  "low_power": false,
//	  "env_file": "/etc/arxont/env",
//	  "env_file_exists": true,
//	  "ca_bundle_path": "/etc/arxont/corp-ca.pem",
//	  "ca_bundle_loaded": true,
//	  "ngrok_skip_browser": false,
//	  "http_proxy": "",
//	  "https_proxy": "",
//	  "no_proxy": "",
//	  "security_heartbeat_interval": "15m0s",
//	  "token_present": true,
//	  "token_masked": "abc***xyz"
//	}
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"
)

// showConfigReport es la estructura serializable. Mantener orden estable de
// campos: clientes de soporte hacen `diff` entre reportes.
type showConfigReport struct {
	Version       string `json:"version"`
	GoOS          string `json:"goos"`
	GoArch        string `json:"goarch"`
	UserAgent     string `json:"user_agent"`
	EndpointMode  string `json:"endpoint_mode"`
	IngestURL     string `json:"ingest_url"`
	RegisterURL   string `json:"register_url"`
	HeartbeatURL  string `json:"heartbeat_url"`
	InventoryURL  string `json:"inventory_url"`
	RefreshTokenURL string `json:"refresh_token_url"`
	VersionURL    string `json:"version_url"`

	Mode      string `json:"mode"`
	Interval  string `json:"interval"`
	LowPower  bool   `json:"low_power"`

	EnvFile        string `json:"env_file"`
	EnvFileExists  bool   `json:"env_file_exists"`
	CABundlePath   string `json:"ca_bundle_path,omitempty"`
	CABundleLoaded bool   `json:"ca_bundle_loaded"`

	NgrokSkipBrowser bool   `json:"ngrok_skip_browser"`
	HTTPProxy        string `json:"http_proxy,omitempty"`
	HTTPSProxy       string `json:"https_proxy,omitempty"`
	NoProxy          string `json:"no_proxy,omitempty"`

	SecurityHeartbeatInterval string `json:"security_heartbeat_interval"`

	TokenPresent bool   `json:"token_present"`
	TokenMasked  string `json:"token_masked,omitempty"`
}

// showConfigInput desacopla la generación del reporte del flag parsing.
// Permite tests determinísticos sin invocar runEntrypoint.
type showConfigInput struct {
	APIURLFlag    string
	IngestURLFlag string
	EnvFileFlag   string
	ModeFlag      string
	Interval      time.Duration
	LowPower      bool
}

// buildShowConfigReport construye el reporte desde las mismas fuentes que
// el ciclo de vida real: resolveIngestURL, resolveAPIToken, env vars y
// archivo gestionado. NO escribe ni envía nada.
func buildShowConfigReport(in showConfigInput) showConfigReport {
	if p := strings.TrimSpace(in.EnvFileFlag); p != "" {
		_ = os.Setenv("ARXONT_ENV_FILE", p)
	}

	r := showConfigReport{
		Version:   AgentVersion,
		GoOS:      runtime.GOOS,
		GoArch:    runtime.GOARCH,
		UserAgent: userAgentString(),
		Mode:      strings.TrimSpace(in.ModeFlag),
		Interval:  in.Interval.String(),
		LowPower:  in.LowPower,
	}

	ingestURL, _ := resolveIngestURL(in.IngestURLFlag, in.APIURLFlag)
	r.IngestURL = ingestURL

	if ingestURL != "" {
		if detectEndpointMode(ingestURL) == endpointModeConsolidated {
			r.EndpointMode = "consolidated"
		} else {
			r.EndpointMode = "legacy"
		}
		r.RegisterURL = derivedEndpoint(ingestURL, pathConsolidatedRegister)
		r.HeartbeatURL = derivedEndpoint(ingestURL, pathConsolidatedHeartbeat)
		r.InventoryURL = derivedEndpoint(ingestURL, pathConsolidatedInventory)
		r.RefreshTokenURL = derivedEndpoint(ingestURL, pathConsolidatedRefreshToken)
		r.VersionURL = derivedEndpoint(ingestURL, pathConsolidatedVersion)
	}

	if envPath := arxontManagedEnvFilePath(); envPath != "" {
		r.EnvFile = envPath
		if info, err := os.Stat(envPath); err == nil && !info.IsDir() {
			r.EnvFileExists = true
		}
	}

	if p := caBundlePath(); p != "" {
		r.CABundlePath = p
		if pool, err := loadCustomRootCAs(); err == nil && pool != nil {
			r.CABundleLoaded = true
		}
	}

	r.NgrokSkipBrowser = ngrokSkipBrowserEnabled()
	r.HTTPProxy = firstNonEmptyEnv("HTTP_PROXY", "http_proxy")
	r.HTTPSProxy = firstNonEmptyEnv("HTTPS_PROXY", "https_proxy")
	r.NoProxy = firstNonEmptyEnv("NO_PROXY", "no_proxy")

	r.SecurityHeartbeatInterval = resolveSecurityHeartbeatInterval().String()

	if token, err := resolveAPIToken(in.EnvFileFlag); err == nil && strings.TrimSpace(token) != "" {
		r.TokenPresent = true
		r.TokenMasked = maskAPIKey(token)
	}

	return r
}

// firstNonEmptyEnv devuelve el primer valor no vacío entre las variables
// indicadas. Útil para casos donde Linux/UNIX tolera mayúsculas y
// minúsculas en las vars de proxy.
func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

// printShowConfigJSON serializa el reporte con indent estable. Errores de
// escritura son fatales para el comando.
func printShowConfigJSON(w io.Writer, r showConfigReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// runShowConfigCLI es el entrypoint llamado desde main_runtime.go cuando
// se invoca --show-config. Devuelve el exit code: 0 si el JSON se imprimió
// correctamente, 1 si falló la escritura (caso raro).
func runShowConfigCLI(envFileFlag, apiURLFlag, ingestURLFlag, modeFlag string, interval time.Duration, lowPower bool) int {
	report := buildShowConfigReport(showConfigInput{
		APIURLFlag:    apiURLFlag,
		IngestURLFlag: ingestURLFlag,
		EnvFileFlag:   envFileFlag,
		ModeFlag:      modeFlag,
		Interval:      interval,
		LowPower:      lowPower,
	})
	if err := printShowConfigJSON(os.Stdout, report); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	return 0
}

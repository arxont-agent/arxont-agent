// diag.go
//
// Comando `--diag`: diagnóstico autónomo de la red para soporte de campo en
// deployments B2B.
//
// Justificación operativa:
//
//	Cuando un cliente reporta "el agente no envía datos" desde una red
//	corporativa, distinguir entre las siete causas habituales (DNS,
//	firewall, proxy, SSL Inspection sin CA configurada, TLS demasiado
//	bajo, credenciales rotadas, backend caído) requería leer logs
//	estructurados, comparar con netcat manual y, en el peor caso, una
//	llamada con el SecOps del cliente. Este comando da el veredicto en
//	una sola ejecución y produce JSON copy-pasteable para tickets.
//
// Salida (stdout) — JSON con la estructura:
//
//	{
//	  "ingest_url": "...",
//	  "user_agent": "ArxontAgent/...",
//	  "ca_bundle_loaded": false,
//	  "checks": [
//	    {"name":"url_parse","status":"ok"},
//	    {"name":"dns_resolve","status":"ok","detail":"..."},
//	    {"name":"tcp_connect","status":"fail","detail":"i/o timeout","hint":"..."},
//	    ...
//	  ],
//	  "overall": "fail"
//	}
//
// Exit code: 0 si todos los checks pasan o se omiten, 1 si alguno falla.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	diagDialTimeout = 5 * time.Second
	diagHTTPTimeout = 10 * time.Second
)

type diagCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "ok" | "fail" | "skip"
	Detail string `json:"detail,omitempty"`
	Hint   string `json:"hint,omitempty"`
}

type diagReport struct {
	IngestURL      string      `json:"ingest_url"`
	UserAgent      string      `json:"user_agent"`
	EndpointMode   string      `json:"endpoint_mode"`
	CABundleLoaded bool        `json:"ca_bundle_loaded"`
	CABundlePath   string      `json:"ca_bundle_path,omitempty"`
	HTTPProxy      string      `json:"http_proxy,omitempty"`
	HTTPSProxy     string      `json:"https_proxy,omitempty"`
	Checks         []diagCheck `json:"checks"`
	Overall        string      `json:"overall"` // "ok" | "fail"
}

// runDiag ejecuta la batería de checks y devuelve el reporte. Es exportable
// (no exportada pero accesible desde el paquete) para que tests la inyecten
// con httptest sin pasar por main.
func runDiag(ctx context.Context, ingestURL, apiKey string) diagReport {
	r := diagReport{
		IngestURL: ingestURL,
		UserAgent: userAgentString(),
		Checks:    make([]diagCheck, 0, 8),
	}

	if mode := detectEndpointMode(ingestURL); mode == endpointModeConsolidated {
		r.EndpointMode = "consolidated"
	} else {
		r.EndpointMode = "legacy"
	}

	if p := caBundlePath(); p != "" {
		r.CABundlePath = p
		if pool, err := loadCustomRootCAs(); err == nil && pool != nil {
			r.CABundleLoaded = true
		}
	}
	r.HTTPProxy = strings.TrimSpace(os.Getenv("HTTP_PROXY"))
	if r.HTTPProxy == "" {
		r.HTTPProxy = strings.TrimSpace(os.Getenv("http_proxy"))
	}
	r.HTTPSProxy = strings.TrimSpace(os.Getenv("HTTPS_PROXY"))
	if r.HTTPSProxy == "" {
		r.HTTPSProxy = strings.TrimSpace(os.Getenv("https_proxy"))
	}

	// --- Check 1: parse de URL ----------------------------------------
	u, err := url.Parse(strings.TrimSpace(ingestURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		r.Checks = append(r.Checks, diagCheck{
			Name:   "url_parse",
			Status: "fail",
			Detail: fmt.Sprintf("URL inválida: %v", err),
			Hint:   "Use ARXONT_INGEST_URL=https://host/api/v1/agent/ingest",
		})
		r.Overall = "fail"
		return r
	}
	r.Checks = append(r.Checks, diagCheck{Name: "url_parse", Status: "ok", Detail: u.String()})

	if u.Scheme != "https" {
		r.Checks = append(r.Checks, diagCheck{
			Name:   "https_scheme",
			Status: "fail",
			Detail: "esquema=" + u.Scheme,
			Hint:   "El agente rechaza http:// en producción. Use https://.",
		})
		r.Overall = "fail"
		return r
	}
	r.Checks = append(r.Checks, diagCheck{Name: "https_scheme", Status: "ok"})

	// --- Check 2: resolución DNS --------------------------------------
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	resolveCtx, cancel := context.WithTimeout(ctx, diagDialTimeout)
	addrs, err := (&net.Resolver{}).LookupHost(resolveCtx, host)
	cancel()
	if err != nil {
		r.Checks = append(r.Checks, diagCheck{
			Name:   "dns_resolve",
			Status: "fail",
			Detail: err.Error(),
			Hint:   "Configure DNS del host o agregue /etc/hosts. Si el cliente usa proxy, el DNS lo resuelve el proxy.",
		})
		r.Overall = "fail"
		return r
	}
	r.Checks = append(r.Checks, diagCheck{
		Name:   "dns_resolve",
		Status: "ok",
		Detail: strings.Join(addrs, ","),
	})

	// --- Check 3: TCP connect al puerto -------------------------------
	dialer := &net.Dialer{Timeout: diagDialTimeout}
	dialCtx, dialCancel := context.WithTimeout(ctx, diagDialTimeout)
	conn, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(host, port))
	dialCancel()
	if err != nil {
		r.Checks = append(r.Checks, diagCheck{
			Name:   "tcp_connect",
			Status: "fail",
			Detail: err.Error(),
			Hint:   "Firewall corporativo bloquea el puerto. Pida whitelist saliente TCP/" + port + " hacia " + host + ".",
		})
		r.Overall = "fail"
		return r
	}
	_ = conn.Close()
	r.Checks = append(r.Checks, diagCheck{Name: "tcp_connect", Status: "ok"})

	// --- Check 4: TLS handshake ---------------------------------------
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if pool, _ := loadCustomRootCAs(); pool != nil {
		tlsCfg.RootCAs = pool
	}
	tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
	tlsCtx, tlsCancel := context.WithTimeout(ctx, diagDialTimeout)
	tlsConn, err := tlsDialer.DialContext(tlsCtx, "tcp", net.JoinHostPort(host, port))
	tlsCancel()
	if err != nil {
		hint := "Si el cliente usa SSL Inspection, exporte ARXONT_CA_BUNDLE con su CA corporativa."
		if strings.Contains(err.Error(), "x509") || strings.Contains(err.Error(), "unknown authority") {
			hint = "Cliente con SSL Inspection. Exporte ARXONT_CA_BUNDLE=/etc/arxont/corp-ca.pem con la CA corporativa en PEM."
		} else if strings.Contains(err.Error(), "protocol version") || strings.Contains(err.Error(), "handshake") {
			hint = "Negociación TLS rechazada. Verifique que el endpoint soporta TLS 1.2+."
		}
		r.Checks = append(r.Checks, diagCheck{
			Name:   "tls_handshake",
			Status: "fail",
			Detail: err.Error(),
			Hint:   hint,
		})
		r.Overall = "fail"
		return r
	}
	state := tlsConn.(*tls.Conn).ConnectionState()
	_ = tlsConn.Close()
	r.Checks = append(r.Checks, diagCheck{
		Name:   "tls_handshake",
		Status: "ok",
		Detail: fmt.Sprintf("version=0x%04x cipher=0x%04x", state.Version, state.CipherSuite),
	})

	// --- Check 5: HTTP HEAD al endpoint de ingest ---------------------
	client := &http.Client{
		Timeout:   diagHTTPTimeout,
		Transport: buildHTTPTransport(defaultIngestTransportOptions()),
	}
	headReq, _ := http.NewRequestWithContext(ctx, http.MethodHead, ingestURL, nil)
	headReq.Header.Set("User-Agent", userAgentString())
	resp, err := client.Do(headReq)
	if err != nil {
		hint := "Verifique conectividad de extremo a extremo; logs del proxy y del backend pueden tener más detalle."
		if strings.Contains(err.Error(), "407") {
			hint = "El proxy corporativo requiere autenticación. Exporte HTTPS_PROXY=http://user:pass@proxy:port o configure NTLM."
		}
		r.Checks = append(r.Checks, diagCheck{
			Name:   "http_head",
			Status: "fail",
			Detail: err.Error(),
			Hint:   hint,
		})
		r.Overall = "fail"
		return r
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	r.Checks = append(r.Checks, diagCheck{
		Name:   "http_head",
		Status: "ok",
		Detail: fmt.Sprintf("status=%d", resp.StatusCode),
	})

	// --- Check 6: autenticación (HEAD con X-Arxont-Key) ---------------
	// Solo si hay apiKey; sirve para diferenciar "el endpoint responde pero
	// mi token está rotado/inválido" de "la red está rota".
	if strings.TrimSpace(apiKey) != "" {
		authReq, _ := http.NewRequestWithContext(ctx, http.MethodHead, ingestURL, nil)
		applyArxontOutHeaders(authReq, apiKey, "diag")
		ar, err := client.Do(authReq)
		if err != nil {
			r.Checks = append(r.Checks, diagCheck{
				Name:   "auth_probe",
				Status: "fail",
				Detail: err.Error(),
			})
			r.Overall = "fail"
			return r
		}
		io.Copy(io.Discard, io.LimitReader(ar.Body, 4096))
		_ = ar.Body.Close()
		status := "ok"
		hint := ""
		if ar.StatusCode == http.StatusUnauthorized || ar.StatusCode == http.StatusForbidden {
			status = "fail"
			hint = "Token rechazado por el backend. Revise ARXONT_TOKEN o rote la API key del agente."
			r.Overall = "fail"
		}
		r.Checks = append(r.Checks, diagCheck{
			Name:   "auth_probe",
			Status: status,
			Detail: fmt.Sprintf("status=%d", ar.StatusCode),
			Hint:   hint,
		})
	} else {
		r.Checks = append(r.Checks, diagCheck{
			Name:   "auth_probe",
			Status: "skip",
			Detail: "sin token configurado",
		})
	}

	if r.Overall == "" {
		r.Overall = "ok"
	}
	return r
}

// printDiagJSON serializa y emite el reporte por stdout. Errores de I/O
// son fatales para el comando (no hay sentido continuar).
func printDiagJSON(w io.Writer, r diagReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// runDiagCLI es el punto de entrada invocado por main_runtime cuando se pasa
// --diag. Resuelve token/URL como las otras subcomandas y termina el proceso
// con exit code apropiado.
func runDiagCLI(envFileFlag, apiURLFlag, ingestURLFlag string, allowInsecure bool) int {
	if p := strings.TrimSpace(envFileFlag); p != "" {
		_ = os.Setenv("ARXONT_ENV_FILE", p)
	}
	apiKey, _ := resolveAPIToken(envFileFlag)
	ingestURL, ingestErr := resolveIngestURL(ingestURLFlag, apiURLFlag)
	if ingestErr != nil {
		ingestURL = strings.TrimSpace(ingestURLFlag)
	}
	if ingestURL == "" {
		ingestURL = strings.TrimSpace(os.Getenv("ARXONT_INGEST_URL"))
	}
	if ingestURL == "" {
		fmt.Fprintln(os.Stderr, `{"overall":"fail","checks":[{"name":"resolve_url","status":"fail","detail":"ARXONT_INGEST_URL no configurada","hint":"defina --ingest-url o --api-url"}]}`)
		return 1
	}
	if strings.HasPrefix(ingestURL, "http://") && !allowInsecure {
		fmt.Fprintln(os.Stderr, `{"overall":"fail","checks":[{"name":"resolve_url","status":"fail","detail":"http:// no permitido","hint":"Use https:// (o --allow-insecure solo para laboratorio)"}]}`)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	report := runDiag(ctx, ingestURL, apiKey)
	if err := printDiagJSON(os.Stdout, report); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	if report.Overall != "ok" {
		return 1
	}
	return 0
}


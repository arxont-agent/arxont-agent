// http_transport.go
//
// Centraliza la construcción de transports HTTP usados por todos los clientes del agente.
//
// Justificación técnica:
//   - Un único punto verifica políticas TLS (MinVersion), proxy del sistema y, en el
//     futuro inmediato (PR-1.2), la inyección de una CA corporativa custom para
//     entornos con SSL Inspection (Fortinet, Palo Alto, Zscaler).
//   - User-Agent identificable permite al equipo de SecOps del cliente crear reglas
//     de bypass específicas en su firewall por App-ID en lugar de inspeccionar todo
//     el tráfico de "Go-http-client/1.1" (default de Go) como si fuera un bot.
//   - Centralizar evita divergencias entre el cliente de ingesta, el de seguridad
//     (heartbeat/inventario) y el de autoupdate.
package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"
)

// userAgentFormat es el patrón del header User-Agent emitido por el agente.
// Formato: "ArxontAgent/<version> (<os>/<arch>)". Estable: el cliente puede
// crear reglas de firewall por prefijo "ArxontAgent/".
const userAgentFormat = "ArxontAgent/%s (%s/%s)"

// ngrokSkipBrowserEnvVar habilita el header `ngrok-skip-browser-warning`
// solo cuando se usa un túnel ngrok en desarrollo. En producción debe estar
// desactivado para no llamar la atención de WAFs/DPI corporativos.
const ngrokSkipBrowserEnvVar = "ARXONT_NGROK_SKIP"

// userAgentString devuelve el User-Agent fijo para todas las peticiones.
//
// Se compone con AgentVersion (inyectado por -ldflags en release) para que
// el SecOps del cliente pueda discriminar versiones desde reglas de firewall
// o logs de proxy sin tocar el binario.
func userAgentString() string {
	v := strings.TrimSpace(AgentVersion)
	if v == "" {
		v = "dev"
	}
	return fmt.Sprintf(userAgentFormat, v, runtime.GOOS, runtime.GOARCH)
}

// ngrokSkipBrowserEnabled reporta si el header `ngrok-skip-browser-warning`
// debe enviarse. Por defecto false (producción). Solo se activa cuando
// ARXONT_NGROK_SKIP=1 / true / yes.
func ngrokSkipBrowserEnabled() bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(ngrokSkipBrowserEnvVar)))
	switch raw {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// httpTransportOptions configura cómo se construye un *http.Transport para los
// clientes HTTP del agente. Mantener valores conservadores: el agente debe
// caber en cualquier red corporativa restrictiva.
type httpTransportOptions struct {
	DialTimeout         time.Duration
	KeepAlive           time.Duration
	TLSHandshakeTimeout time.Duration
	MaxIdleConns        int
	MaxIdleConnsPerHost int
	IdleConnTimeout     time.Duration
	// ResponseHeaderTimeout se aplica solo si > 0. Algunos clientes (autoupdate,
	// que descarga binarios grandes) deben dejarlo en 0 para no abortar.
	ResponseHeaderTimeout time.Duration
}

// defaultIngestTransportOptions son los valores usados por el cliente de
// ingesta y los clientes de seguridad (heartbeat / inventario).
//
// Conservadores intencionalmente: si el backend tarda >2 s en empezar a responder,
// es mejor reintentar que esperar — el buffer offline absorbe el rebote.
func defaultIngestTransportOptions() httpTransportOptions {
	return httpTransportOptions{
		DialTimeout:           5 * time.Second,
		KeepAlive:             30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   5,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 2 * time.Second,
	}
}

// defaultAutoupdateTransportOptions sirve para autoupdate: descarga binarios
// grandes (>10 MB) y no debe abortar por ResponseHeaderTimeout corto.
func defaultAutoupdateTransportOptions() httpTransportOptions {
	return httpTransportOptions{
		DialTimeout:         5 * time.Second,
		KeepAlive:           30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
		// ResponseHeaderTimeout=0: la descarga puede tomar minutos en redes lentas.
	}
}

// buildHTTPTransport construye un *http.Transport con políticas comunes:
//
//   - Proxy del entorno (`HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`).
//   - HTTP/2 cuando esté disponible.
//   - TLS 1.2 como mínimo (requisito de auditoría SOC2/ISO 27001/NIS2; muchos
//     appliances todavía negocian TLS 1.0/1.1 si el cliente lo permite).
//   - RootCAs del sistema + CA corporativa opcional (PR-1.2; ARXONT_CA_BUNDLE).
//
// No se establece TLSClientConfig.InsecureSkipVerify: el agente nunca debe
// hablar TLS sin verificar la cadena, incluso en redes con SSL Inspection.
// Para SSL Inspection corporativa, el operador debe instalar la CA en el
// store del SO o usar ARXONT_CA_BUNDLE.
func buildHTTPTransport(opts httpTransportOptions) *http.Transport {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	// Carga de CA bundle corporativa (si está configurada) — se implementa en
	// http_ca.go (PR-1.2). El helper devuelve nil si no hay bundle, lo que deja
	// el pool por defecto del sistema operativo activo.
	if pool, err := loadCustomRootCAs(); err == nil && pool != nil {
		tlsCfg.RootCAs = pool
	}
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   opts.DialTimeout,
			KeepAlive: opts.KeepAlive,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          opts.MaxIdleConns,
		MaxIdleConnsPerHost:   opts.MaxIdleConnsPerHost,
		IdleConnTimeout:       opts.IdleConnTimeout,
		TLSHandshakeTimeout:   opts.TLSHandshakeTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: opts.ResponseHeaderTimeout,
		TLSClientConfig:       tlsCfg,
	}
}

// http_ca.go
//
// Inyección opcional de una CA corporativa custom para entornos con SSL
// Inspection (Fortinet / Palo Alto / Zscaler).
//
// Justificación técnica:
//   Los firewalls empresariales de nueva generación interceptan el tráfico
//   HTTPS, lo descifran para inspección de contenido y lo vuelven a cifrar
//   con un certificado firmado por una CA interna del cliente. Si el agente
//   solo confía en las CAs públicas del sistema, Go fallará el handshake con
//   "x509: certificate signed by unknown authority" y el agente no podrá
//   enviar telemetría.
//
//   En lugar de bajar la verificación (InsecureSkipVerify, rompe la seguridad),
//   este módulo permite al administrador del host inyectar el PEM de su CA
//   corporativa con la variable de entorno:
//
//       ARXONT_CA_BUNDLE=/etc/arxont/corporate-ca.pem
//
//   El bundle se ADJUNTA al pool del sistema (no lo reemplaza): así seguimos
//   confiando en las CAs públicas para autoupdate y, además, aceptamos el
//   certificado regenerado por el firewall corporativo.
//
package main

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

// caBundleEnvVar es el nombre de la variable de entorno que apunta al PEM
// con CAs corporativas adicionales.
const caBundleEnvVar = "ARXONT_CA_BUNDLE"

// caBundlePathHook permite a los tests inyectar una ruta sin tocar el entorno.
// Si no es nil, sustituye el valor de ARXONT_CA_BUNDLE.
var caBundlePathHook func() string

// caBundleLogOnce evita ruido en logs: el resultado de cargar el bundle se
// reporta una sola vez por proceso (la función la llama cada cliente HTTP
// en su inicialización; sin throttle saldrían 3 entradas idénticas).
var caBundleLogOnce sync.Once

// caBundlePath devuelve la ruta efectiva al bundle.
//
// Prioridad de resolución:
//  1. Hook de test (si está definido).
//  2. Variable de entorno del proceso (`ARXONT_CA_BUNDLE`).
//  3. Entrada `ARXONT_CA_BUNDLE` dentro del archivo env gestionado
//     (`/etc/arxont/env` en Linux, ruta equivalente en otras plataformas).
//
// La tercera opción permite que el operador defina la CA corporativa en el
// mismo archivo donde están las credenciales sin exigir un `Environment=`
// extra en la unit de systemd. Si no se encuentra en ninguna fuente, se
// devuelve cadena vacía y el agente usa el truststore del SO.
func caBundlePath() string {
	if caBundlePathHook != nil {
		return strings.TrimSpace(caBundlePathHook())
	}
	if v := strings.TrimSpace(os.Getenv(caBundleEnvVar)); v != "" {
		return v
	}
	if envPath := arxontManagedEnvFilePath(); envPath != "" {
		if v, err := readEnvValueFromFile(envPath, caBundleEnvVar); err == nil {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

// loadCustomRootCAs devuelve un *x509.CertPool combinado:
//
//   - Pool del sistema operativo (cadenas públicas: Let's Encrypt, DigiCert, etc.).
//   - + las CAs adicionales contenidas en ARXONT_CA_BUNDLE.
//
// Comportamiento:
//   - Sin ARXONT_CA_BUNDLE configurado → devuelve (nil, nil). Go usará el pool
//     del SO automáticamente en TLSClientConfig.RootCAs=nil.
//   - Con bundle válido → devuelve el pool combinado.
//   - Con bundle ilegible (permisos) o PEM sin certificados → devuelve error.
//     El caller (buildHTTPTransport) lo ignora y degrada al pool del SO para
//     evitar dejar al agente sin red por una mala configuración; el error se
//     refleja en logs con un único evento "ca_bundle_load_failed".
//
// Justificación de seguridad:
//
//	No se sustituye el pool del sistema — se EXTIENDE. Si añadiéramos solo
//	la CA corporativa, perderíamos la confianza en las cadenas públicas
//	usadas por el endpoint de autoupdate (cuando apunta a un dominio
//	público) y por terceros. Solo se acepta lo que el operador firma o lo
//	que ya estaba en el truststore del SO.
func loadCustomRootCAs() (*x509.CertPool, error) {
	path := caBundlePath()
	if path == "" {
		return nil, nil
	}

	pemBytes, err := os.ReadFile(path)
	if err != nil {
		logCABundleOnce("ca_bundle_load_failed", "no se pudo leer ARXONT_CA_BUNDLE", path, err)
		return nil, fmt.Errorf("ARXONT_CA_BUNDLE: leer %q: %w", path, err)
	}

	pool, sysErr := x509.SystemCertPool()
	if sysErr != nil || pool == nil {
		// En Windows hasta Go 1.18+ SystemCertPool puede devolver nil con
		// error: "crypto/x509: system root pool is not available on Windows".
		// En ese caso usamos un pool vacío y dejamos que el bundle aporte
		// la única CA de confianza. El operador debe ser consciente: si su
		// CA corporativa NO firma el endpoint público de autoupdate, la
		// descarga fallará. Lo logueamos para que aparezca en diagnóstico.
		pool = x509.NewCertPool()
		logCABundleOnce("ca_bundle_system_pool_unavailable",
			"SystemCertPool no disponible; bundle se aplica sobre pool vacío",
			path, sysErr)
	}

	if !pool.AppendCertsFromPEM(pemBytes) {
		logCABundleOnce("ca_bundle_invalid_pem",
			"PEM no contiene certificados parseables", path, nil)
		return nil, errors.New("ARXONT_CA_BUNDLE: no se pudo parsear ningún certificado del PEM")
	}

	logCABundleOnce("ca_bundle_loaded",
		"CA corporativa cargada y confiable para todas las conexiones HTTPS del agente",
		path, nil)
	return pool, nil
}

func logCABundleOnce(event, msg, path string, err error) {
	caBundleLogOnce.Do(func() {
		fields := map[string]any{
			"event": event,
			"path":  path,
		}
		if err != nil {
			fields["error"] = err.Error()
		}
		if event == "ca_bundle_loaded" {
			logInfo(event, msg, fields)
			return
		}
		logWarn(event, msg, fields)
	})
}

// resetCABundleLogOnceForTests permite a los tests forzar nuevos eventos
// de logueo entre casos. No debe usarse en código de producción.
func resetCABundleLogOnceForTests() {
	caBundleLogOnce = sync.Once{}
}

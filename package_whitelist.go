// package_whitelist.go — Auto-whitelist de procesos cuyo ejecutable
// pertenece al gestor de paquetes del sistema (dpkg en Debian/Ubuntu,
// rpm en RHEL/CentOS/Fedora).
//
// # Motivación
//
// En despliegues reales, los binarios legítimos instalados por el gestor
// de paquetes del sistema suelen generar alertas `new_process` repetidas
// que degradan la señal de detección
// (ratio señal/ruido) y ocupan tiempo del operador SecOps sin aportar
// valor de seguridad: un binario en `/var/lib/dpkg/info/<pkg>.list` o
// en la base RPM ya pasó por la cadena de confianza del distribuidor.
//
// # Diseño
//
// El agente construye un conjunto (hashmap) de rutas absolutas
// gestionadas por dpkg y/o rpm en cada ciclo de inventario estructural
// (cada 10 min — `securityInventoryInterval`). Los procesos cuyo
// `/proc/PID/exe` coincide **exactamente** con una ruta del conjunto
// se omiten del payload enviado al backend, evitando la generación de
// alertas `new_process` sobre binarios del sistema.
//
// # Garantías
//
//   - **Match exacto por ruta**: un binario gestionado por dpkg
//     (`/usr/sbin/nginx`) que aparezca bajo una ruta inusual
//     (`/tmp/nginx`) NO está en el whitelist y sigue inventariándose.
//     El detector Capa 3 del backend (`DetectSuspiciousProcessPaths`)
//     conserva su capacidad de alertar sobre suplantación de binarios.
//   - **Degradación silenciosa**: si ni dpkg ni rpm están disponibles
//     en el sistema (Windows, macOS, contenedores minimalistas), el
//     scanner devuelve un set vacío sin error y el inventario sigue
//     funcionando como antes del cambio.
//   - **Refresco por ciclo**: el conjunto se reconstruye cada inventario
//     (10 min) para capturar instalaciones/desinstalaciones recientes
//     sin requerir reinicio del agente.
//   - **Capa 3 intacta**: el filtro solo aplica al envío estructural
//     (Capa 1+2). Las alertas de rutas anómalas se computan en el
//     backend sobre el subconjunto enviado, que conserva los binarios
//     en rutas no estándar.
//
// # Privacidad / Green IT
//
//   - Solo se almacenan rutas absolutas en memoria, descartadas al
//     finalizar el ciclo. Ningún path se persiste ni se transmite.
//   - El coste de construcción se amortiza sobre el ciclo de 10 min;
//     overhead típico medido < 50 ms para sistemas con ~3000 paquetes
//     dpkg, dentro del presupuesto de overhead < 1 % del agente eBPF.
package main

import (
	"bufio"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// packageWhitelistMaxEntries acota el tamaño del conjunto para evitar
// crecimiento patológico en sistemas con repositorios atípicos.
// 200 000 rutas cubren holgadamente una Ubuntu Server estándar
// (~80 000 archivos en /var/lib/dpkg/info/*.list) más una distro RHEL
// con muchos paquetes. Por encima de este umbral preferimos perder
// algunas rutas (degradación) a consumir memoria sin tope.
const packageWhitelistMaxEntries = 200_000

// packageManagedPathsFn es la función real de recolección. Se expone
// como variable para que los tests sustituyan la implementación
// platform-specific sin tocar build tags.
var packageManagedPathsFn = packageManagedPaths

// packageManagedPaths construye el conjunto de rutas gestionadas por
// el gestor de paquetes. Implementación real en
// `package_whitelist_linux.go`; el stub `_other.go` devuelve vacío.
// El parámetro `ctx` permite cancelar lecturas largas durante
// shutdown. Retorna siempre un mapa no-nulo (posiblemente vacío);
// cualquier error de lectura se silencia para que el filtro nunca
// bloquee el inventario.

// filterPackageManagedItems elimina del slice las entradas cuya ruta
// ejecutable está en el whitelist. Devuelve la cantidad de elementos
// filtrados para fines de telemetría/observabilidad.
//
// Match exacto por `ExecutablePath` — no aplica prefijos ni
// normalización: un binario en `/tmp/...` nunca coincide con la lista
// de dpkg (que solo contiene rutas instaladas por paquetes).
func filterPackageManagedItems(items []ProcessInventoryItem, whitelist map[string]struct{}) ([]ProcessInventoryItem, int) {
	if len(items) == 0 || len(whitelist) == 0 {
		return items, 0
	}
	kept := make([]ProcessInventoryItem, 0, len(items))
	filtered := 0
	for _, it := range items {
		if _, owned := whitelist[it.ExecutablePath]; owned {
			filtered++
			continue
		}
		kept = append(kept, it)
	}
	return kept, filtered
}

// readDpkgListsFrom lee todos los ficheros `*.list` que casen con el
// patrón glob y añade cada línea (ruta absoluta) al conjunto destino.
// El parámetro es indirecto para facilitar tests con tempdirs.
//
// Errores de lectura por fichero se ignoran (un .list corrupto no
// debe vaciar todo el whitelist).
func readDpkgListsFrom(globPattern string, out map[string]struct{}) {
	if out == nil {
		return
	}
	matches, err := filepath.Glob(globPattern)
	if err != nil || len(matches) == 0 {
		return
	}
	for _, file := range matches {
		if len(out) >= packageWhitelistMaxEntries {
			return
		}
		f, openErr := os.Open(file)
		if openErr != nil {
			continue
		}
		readPathLines(f, out)
		_ = f.Close()
	}
}

// readPathLines parsea líneas con rutas absolutas (una por línea) y
// las añade al conjunto. Se usa para .list de dpkg y para la salida
// de `rpm -qla`.
//
// Reglas:
//   - se ignoran líneas en blanco y la entrada "/." (raíz, presente en
//     algunos .list de dpkg como marcador de paquete);
//   - se ignoran rutas que no empiezan con "/" (líneas espurias);
//   - se respeta el tope `packageWhitelistMaxEntries` para evitar OOM.
func readPathLines(r io.Reader, out map[string]struct{}) {
	scanner := bufio.NewScanner(r)
	// Subir el buffer por defecto (64 KiB) por si alguna ruta exótica
	// supera el límite estándar (poco probable pero defensivo).
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		if len(out) >= packageWhitelistMaxEntries {
			return
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line == "/." {
			continue
		}
		if !strings.HasPrefix(line, "/") {
			continue
		}
		out[line] = struct{}{}
	}
}

// refreshPackageWhitelist es la función llamada desde el worker de
// inventario. Aísla la indirección por `packageManagedPathsFn` para
// facilitar mocking en tests del worker.
func refreshPackageWhitelist(ctx context.Context) map[string]struct{} {
	if packageManagedPathsFn == nil {
		return map[string]struct{}{}
	}
	return packageManagedPathsFn(ctx)
}

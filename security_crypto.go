// security_crypto.go — Caché de hashes SHA256 de ejecutables para inventario de seguridad (Capa 1).
//
// Evita releer el mismo binario en cada barrido de 10 minutos cuando el path no cambia,
// reduciendo I/O en disco (Green IT).
//
// Bloque D #24 (2026-05-25)
//
//	El cache pasó de `map[string]string` sin tope a una **LRU bounded
//	de 10 000 entradas** (`lru.go`). Antes, en hosts long-uptime
//	(> 30 días) con desarrollo activo (compiladores, scripts efímeros)
//	el cache podía crecer hasta 10-20 MiB, llegando a OOM-killar al
//	agente en contenedores Kubernetes con `memory limit` estricto
//	(50-100 MiB). Con el tope nuevo el techo de memoria del cache es
//	predecible (~1.4 MiB en el peor caso: 10 000 entries × ~144 B por
//	entry incluyendo path + hash + overhead LRU). Los hosts típicos
//	(50-200 procesos vistos) ni notan el cambio: caben holgadamente
//	en la LRU sin alcanzar el tope ni triggerizar evictions.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"
)

const (
	executableHashUnknown = "unknown"
	// executableHashCacheMaxEntries acota el cache LRU. 10 000 cubre
	// flotas de desarrollo agresivas (CI runners, devboxes con npm/cargo
	// instalando paquetes cada commit) sin techo de RAM impredecible.
	// Si en producción se observa un ratio de evictions sostenidamente
	// > 5 %, considerar subir a 20 000.
	executableHashCacheMaxEntries = 10_000
)

// executableHashCache es la caché LRU global de hashes SHA256 indexados
// por path absoluto. Reemplaza al `sync.Map` sin cota original.
var executableHashCache = newLRUCache(executableHashCacheMaxEntries)

// HashExecutableFile devuelve el SHA256 hex (64 caracteres) del fichero en executablePath.
// Usa caché LRU global por path; si no se puede leer el fichero devuelve "unknown".
// El valor "unknown" SÍ se cachea para evitar reintentos repetidos sobre paths que
// nunca van a poder leerse (procesos efímeros, paths con permisos restringidos), pero
// con coste cero porque la entrada participa de la política LRU como cualquier otra.
func HashExecutableFile(executablePath string) string {
	path := strings.TrimSpace(executablePath)
	if path == "" || path == "[unknown]" || strings.HasPrefix(path, "ephemeral:pid:") {
		return executableHashUnknown
	}

	if h, ok := executableHashCache.Get(path); ok {
		return h
	}

	h := computeSHA256Hex(path)
	executableHashCache.Set(path, h)
	return h
}

// executableHashCacheStats expone hits/misses/evictions del cache.
// Útil para el `health.json` (Bloque C #21) y para diagnóstico
// operacional sin necesidad de instrumentación externa.
func executableHashCacheStats() (hits, misses, evictions int64) {
	return executableHashCache.Stats()
}

// resetExecutableHashCacheForTest recrea la caché desde cero (incluyendo
// contadores). Sólo para tests; no llamar en producción.
func resetExecutableHashCacheForTest() {
	executableHashCache = newLRUCache(executableHashCacheMaxEntries)
}

func computeSHA256Hex(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return executableHashUnknown
	}
	defer f.Close()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return executableHashUnknown
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

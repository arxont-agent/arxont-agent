// buffer_kdf.go — KDF (Key Derivation Function) del buffer cifrado
// con migración transparente SHA256-direct → Argon2id (Bloque F #9).
//
// Problema que cierra
//
//	Antes (`deriveBufferKey` en `buffer.go`):
//	  key32 = SHA256(hardware_id || salt)
//
//	El hardware_id típicamente es una cadena de baja entropía (MachineGuid
//	de Windows = 36 caracteres alfanuméricos, /etc/machine-id = 32 hex
//	caracteres, IORegistry UUID = 36 caracteres). Un SHA256 directo es
//	vulnerable a brute-force con GPU/ASIC:
//	  - Una RTX 4090 hace ~70 GH/s de SHA256.
//	  - El espacio de búsqueda efectivo de un MachineGuid de Windows
//	    con la salt estática "arxont-buffer-v1-2025" es enumerable en
//	    días/semanas si el atacante extrae el FS del cliente.
//
//	Escenario de ataque: laptop perdida con el agente, el ladrón monta
//	el disco offline. El buffer cifrado contiene snapshots con paths
//	de ejecutables, hashes SHA256, listas de procesos del último día.
//	Sin Argon2id, recuperar la clave es factible. Con Argon2id, el
//	costo (en GPU-segundos) sube ~4 órdenes de magnitud.
//
// Solución
//
//	`deriveBufferKey` ahora devuelve una clave Argon2id con parámetros
//	OWASP 2024 mínimos para login:
//	  - time     = 1     iteración
//	  - memory   = 64 MB
//	  - threads  = 4
//	  - keyLen   = 32 bytes
//	  - salt     = bufferEncryptionSalt (estática, valor único de la app)
//
//	Costo en CPU: ~50-100 ms por derivación (single core). Como solo se
//	llama UNA VEZ al `setKeyIdentity` y se cachea en la struct, el
//	overhead operacional es nulo (cero impacto en ciclos de 5 s).
//
// Migración transparente
//
//	El cifrado AES-GCM produce ciphertext indistinguible de aleatorio.
//	No hay "magic byte" externo del cipher. Para migrar sin requerir
//	una marca interna en cada entrada, usamos un schema dual-key:
//
//	  - encriptamos siempre con la clave NUEVA (Argon2id v2).
//	  - desencriptamos intentando v2 primero; si falla con "tag
//	    mismatch", reintentamos con v1 (SHA256-direct legacy). Si v1
//	    funciona, el caller re-encriptará la entrada con v2 al
//	    siguiente drain (mecanismo transparente: las entradas drenadas
//	    se eliminan del bucket; las nuevas entran cifradas con v2).
//
//	El costo del fallback es < 1 ms de AES-GCM extra por entrada
//	legacy, despreciable. La transición es completa después de drenar
//	una vez el buffer post-upgrade.
//
// Compatibilidad
//
//	Backward-compatible total: hosts con buffers cifrados con v1 siguen
//	pudiendo leer sus snapshots tras el upgrade. La nueva dependencia
//	`golang.org/x/crypto` (paquete `argon2`, ~ 50 KiB de código + deps)
//	es la stdlib extendida oficial de Go; ya está en uso transitivo en
//	el proyecto. No hay cambios al wire format ni al esquema de bbolt.
package main

import (
	"crypto/sha256"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/argon2"
)

// bufferKDFLegacyFallbackCount cuenta cuántas veces el agente leyó
// una entrada cifrada con la clave v1 (SHA256-direct) tras la
// migración a Argon2id (Bloque F #9). Métrica útil para saber cuándo
// es seguro eliminar la rama legacy (cuando llega a 0 sostenido
// durante varios drains, típicamente tras 1-2 ciclos completos del
// buffer post-upgrade).
//
// Expuesta vía `bufferKDFLegacyFallbackStats()` para consumo desde
// `health.json` (Bloque C #21) o métricas Prometheus futuras
// (Bloque D #25, diferido).
var bufferKDFLegacyFallbackCount atomic.Int64

// bufferKDFLegacyFallbackStats devuelve el contador acumulado lock-free.
func bufferKDFLegacyFallbackStats() int64 {
	return bufferKDFLegacyFallbackCount.Load()
}

// resetBufferKDFLegacyFallbackForTest pone el contador a 0. Sólo para tests.
func resetBufferKDFLegacyFallbackForTest() {
	bufferKDFLegacyFallbackCount.Store(0)
}

// Parámetros Argon2id (Bloque F #9).
//
// Referencia: OWASP Password Storage Cheat Sheet (2024-Q4) — para
// derivación "lower-security login backend" recomienda:
//
//	t = 1, m = 47104 KB (~46 MB), p = 1, salt 128 bits.
//
// Subimos a m = 65536 KB (64 MB) y p = 4 para aprovechar CPUs modernas
// sin penalizar single-core legacy demasiado (la derivación se hace
// UNA vez al arranque, no en hot path).
const (
	argon2BufferTime    uint32 = 1
	argon2BufferMemory  uint32 = 64 * 1024 // KiB → 64 MiB
	argon2BufferThreads uint8  = 4
	argon2BufferKeyLen  uint32 = 32
)

// deriveBufferKey devuelve la clave v3 (Argon2id + salt por host). Alias de
// deriveBufferKeyV3 para tests y documentación.
func deriveBufferKey(hardwareID string) []byte {
	return deriveBufferKeyV3(hardwareID)
}

// deriveBufferKeySaltForIdentity genera salt Argon2 único por hardware_id (P9).
// Evita rainbow tables cross-host con salt estático embebido en el binario.
func deriveBufferKeySaltForIdentity(identityNormalized string) []byte {
	sum := sha256.Sum256([]byte("arxont-buffer-kdf-salt-v3:" + identityNormalized + "\x00" + bufferEncryptionSalt))
	return sum[:16]
}

// deriveBufferKeyV3 deriva la clave activa con Argon2id y salt por identidad.
func deriveBufferKeyV3(hardwareID string) []byte {
	id := normalizeBufferKeyIdentity(hardwareID)
	return argon2.IDKey(
		[]byte(id),
		deriveBufferKeySaltForIdentity(id),
		argon2BufferTime,
		argon2BufferMemory,
		argon2BufferThreads,
		argon2BufferKeyLen,
	)
}

// deriveBufferKeyV2 reproduce Argon2id con salt global fijo (pre-P9).
func deriveBufferKeyV2(hardwareID string) []byte {
	id := normalizeBufferKeyIdentity(hardwareID)
	return argon2.IDKey(
		[]byte(id),
		[]byte(bufferEncryptionSalt),
		argon2BufferTime,
		argon2BufferMemory,
		argon2BufferThreads,
		argon2BufferKeyLen,
	)
}

// deriveBufferKeyLegacyV1 reproduce la derivación SHA256-direct previa
// al Bloque F #9. Solo se usa en `decryptSnapshotWithFallback` para
// leer buffers cifrados antes del upgrade. NO debe usarse para cifrar
// entradas nuevas.
func deriveBufferKeyLegacyV1(hardwareID string) []byte {
	id := normalizeBufferKeyIdentity(hardwareID)
	sum := sha256.Sum256([]byte(id + bufferEncryptionSalt))
	return sum[:]
}

// normalizeBufferKeyIdentity centraliza el fallback `hostname` cuando
// `hardware_id` está vacío. Mantener idéntica esta función entre v1 y
// v2 es CRÍTICO para que el fallback de lectura funcione: si el
// host no expone `hardware_id` consistente, ambas derivaciones tienen
// que arrancar del MISMO string.
func normalizeBufferKeyIdentity(hardwareID string) string {
	id := strings.TrimSpace(hardwareID)
	if id == "" {
		hn, err := os.Hostname()
		if err != nil || strings.TrimSpace(hn) == "" {
			hn = "unknown-host"
		}
		id = hn
	}
	return id
}

// decryptSnapshotWithFallback intenta desencriptar con keyV2 (Argon2 salt fijo)
// y fallback a keyV1 (SHA256 legacy). Preferir decryptSnapshotWithKeyChain.
func decryptSnapshotWithFallback(data, keyV2, keyV1 []byte) (plain []byte, usedLegacy bool, err error) {
	plain, idx, err := decryptSnapshotWithKeyChain(data, keyV2, keyV1)
	if err != nil {
		return nil, false, err
	}
	return plain, idx > 0, nil
}

// decryptSnapshotWithKeyChain prueba claves en orden (v3 → v2 → v1).
func decryptSnapshotWithKeyChain(data []byte, keys ...[]byte) (plain []byte, keyIndex int, err error) {
	var lastErr error
	for i, key := range keys {
		if len(key) == 0 {
			continue
		}
		plain, err = decryptSnapshot(data, key)
		if err == nil {
			return plain, i, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, -1, lastErr
	}
	return nil, -1, errors.New("no encryption keys provided")
}

// bufferKeyCache cachea las claves derivadas v2 y v1 por hardware_id
// para evitar re-derivar Argon2id (~80 ms) en cada acceso al buffer.
//
// La cache es global porque el `localBuffer` puede crearse y destruirse
// múltiples veces durante la vida del proceso (e.g. recreación tras
// ENOSPC fallback), pero la identidad del host es estable.
type bufferKeyCache struct {
	mu      sync.Mutex
	entries map[string]bufferKeyCacheEntry
}

type bufferKeyCacheEntry struct {
	v3 []byte
	v2 []byte
	v1 []byte
}

var globalBufferKeyCache = &bufferKeyCache{entries: make(map[string]bufferKeyCacheEntry)}

// keysFor devuelve (claveV3, claveV2, claveV1) para el identityNormalizado dado.
func (c *bufferKeyCache) keysFor(identityNormalized string) (v3, v2, v1 []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[identityNormalized]; ok {
		return e.v3, e.v2, e.v1
	}
	v3 = deriveBufferKeyV3(identityNormalized)
	v2 = deriveBufferKeyV2(identityNormalized)
	sum := sha256.Sum256([]byte(identityNormalized + bufferEncryptionSalt))
	v1 = sum[:]
	c.entries[identityNormalized] = bufferKeyCacheEntry{v3: v3, v2: v2, v1: v1}
	return v3, v2, v1
}

// resetBufferKeyCacheForTest limpia la cache. Sólo para tests.
func resetBufferKeyCacheForTest() {
	globalBufferKeyCache.mu.Lock()
	defer globalBufferKeyCache.mu.Unlock()
	globalBufferKeyCache.entries = make(map[string]bufferKeyCacheEntry)
}

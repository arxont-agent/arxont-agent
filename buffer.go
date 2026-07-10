// buffer.go — Buffer offline bbolt para el agente ARXONT con resiliencia operativa.
//
// Decisión de diseño (bbolt frente a NDJSON o SQLite):
//   - NDJSON append-only es simple pero sin transacciones: un crash a mitad de escritura
//     deja líneas truncadas y requiere barrido lineal en drain (O(n) disco por arranque).
//   - SQLite aporta SQL y ACID, pero en Go implica CGO o motores pesados; sube superficie
//     de mantenimiento y tamaño del binario (huella carbono del despliegue).
//   - bbolt (BoltDB) ofrece transacciones ACID en un solo archivo, API mínima, pure Go
//     y sin CGO: encaja con binarios estáticos multiplataforma y overhead acotado.
//
//   bbolt aporta ACID ante crashes; la capa de resiliencia garantiza que fallos de
//   bloqueo, disco, corrupción o rutas no privilegiadas no detengan el monitoreo.
//
// Principio Green IT:
//   Logs estructurados con componente fijo reducen tiempo de diagnóstico y ruido
//   en pipelines SIEM (menos reprocesos = menos CPU aguas arriba).
//
// Garantías:
//   - ACID en disco vía bbolt; en memoria FIFO acotado (bufferMemoryMaxItems).
//   - Idempotente en drain (backend deduplica por UUID de snapshot).
//   - El agente no hace panic ni aborta por fallos del buffer: siempre hay fallback.
package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"
)

const (
	snapshotsBucketName = "snapshots"
	metaBucketName      = "meta"
	metaKeyBatchDisabled = "batch_disabled"

	// maxBufferBytes — tope superior absoluto del buffer offline en disco.
	//
	// Dimensionamiento (Bloque D, 2026-05-25):
	//   - Snapshot JSON realista enriquecido: ~5.82 KiB.
	//   - Tras compresión-en-disco (DEFLATE L6, frame v2): ~1.13 KiB.
	//   - Overhead bbolt por registro (clave nano + page padding):
	//     ~50-80 B.
	//   - Total efectivo por snapshot en disco: ~1.21 KiB.
	//   - Promesa pública: "3 días de outage cubiertos en ≤ 56 MiB".
	//     56 MiB / 1.21 KiB ≈ 47 800 snapshots ≈ 2.76 días a 5 s
	//     (sin contar overhead bbolt) o 51 840 snapshots ≈ 3.00 días
	//     tomando overhead conservador. Con jitter de tamaño por
	//     procesos atípicos, el límite por bytes asegura el tope físico
	//     y `maxBufferKeys` asegura el horizonte temporal.
	maxBufferBytes = 56 * 1024 * 1024 // 56 MiB — promesa 3 días de outage
	// maxBufferKeys — tope superior absoluto de snapshots en disco.
	//
	// Cálculo: 3 días × 86 400 s / 5 s de ciclo = 51 840 snapshots.
	// Si la compresión cae (procesos atípicos) el límite por bytes se
	// alcanza antes y dispara el trim FIFO; si la compresión es mejor
	// (caso típico) este límite acota el horizonte temporal a 3 días
	// exactos sin desperdiciar disco.
	maxBufferKeys = 51_840 // 3 días exactos a 5 s
	// lowPowerBufferBytes/Keys — modo --low-power (ciclo 60 s). El
	// horizonte temporal y el espacio son menos exigentes; mantenemos
	// el dimensionamiento previo porque el factor que ejerce presión
	// real son las claves, no los bytes (32 MiB sobran tras compresión).
	lowPowerBufferBytes = 32 * 1024 * 1024 // 32 MiB
	lowPowerBufferKeys  = 2_000            // ~33 h a 60 s
	// bufferTrimCount — número de snapshots descartados en cada poda
	// FIFO cuando se alcanza el límite. Ratio aproximado 14 % del
	// total para coincidir con el comportamiento previo (10 000 / 70 000).
	// Tras la poda, el buffer queda con holgura suficiente para
	// continuar capturando sin pisar el límite en el siguiente ciclo.
	bufferTrimCount = 7_400

	drainReadBatchSize = 100

	nanoKeyWidth = 20

	maxPruneIterations = 500

	// byteTrimWhenKeyCountExceeds — umbral preparado para una política de
	// trim por bytes (no solo por número de claves). Mantener como
	// referencia de diseño para la próxima iteración del buffer.
	//nolint:unused // pendiente de cablear cuando se implemente trim-by-bytes
	byteTrimWhenKeyCountExceeds = maxBufferKeys * 3 / 4

	bufferLockTimeout    = 3 * time.Second
	bufferRetryInterval  = 30 * time.Second
	bufferMemoryMaxItems = 1000

	// bufferCapacityWarnRatio — umbral relativo (H-010) para avisar al operador
	// antes de alcanzar el tope de ~3 días de outage.
	bufferCapacityWarnRatio = 0.75
	// bufferCapacityWarnCooldown evita spam en journal cuando el host sigue offline.
	bufferCapacityWarnCooldown = time.Hour
	// defaultIngestIntervalSec — ciclo estándar de ingesta (5 s) para estimar horas restantes.
	defaultIngestIntervalSec = 5

	bufferEncryptionSalt = "arxont-agent-buffer-v1"
	gcmNonceSize         = 12
)

// bufferMaxKeysTestOverride sustituye maxBufferKeys en la poda por claves cuando es > 0 (solo tests).
var bufferMaxKeysTestOverride atomic.Int32

// bufferTestLockTimeoutNS si > 0 sustituye bufferLockTimeout en bbolt.Open (tests; atómico para t.Parallel).
var bufferTestLockTimeoutNS atomic.Int64

func effectiveBufferLockTimeout() time.Duration {
	if ns := bufferTestLockTimeoutNS.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return bufferLockTimeout
}

// ErrBufferLockTimeout se retorna en Windows tras agotar reintentos por sharing violation.
// En otros SO no se usa; errors.Is sigue siendo seguro.
var ErrBufferLockTimeout = errors.New("buffer: agotados reintentos de apertura bbolt")

// bufferTestRetryIntervalNS si > 0 sustituye bufferRetryInterval (tests; atómico para t.Parallel).
var bufferTestRetryIntervalNS atomic.Int64

// bufferLastDiskFreeBytesForTest guarda el último valor de espacio libre logueado ante ENOSPC (tests).
var bufferLastDiskFreeBytesForTest atomic.Int64

// bufferBoltUpdate permite inyectar fallos en tests (p. ej. ENOSPC).
var bufferBoltUpdate = func(db *bolt.DB, fn func(*bolt.Tx) error) error {
	if db == nil {
		return fmt.Errorf("buffer: bbolt db nil")
	}
	return db.Update(fn)
}

// bufferOptions acota la cola offline; cero en un campo usa los defaults de paquete.
type bufferOptions struct {
	maxKeys  int
	maxBytes int64
}

func (o bufferOptions) effectiveMaxKeys() int {
	if o.maxKeys > 0 {
		return o.maxKeys
	}
	return maxBufferKeys
}

func (o bufferOptions) effectiveMaxBytes() int64 {
	if o.maxBytes > 0 {
		return o.maxBytes
	}
	return int64(maxBufferBytes)
}

type localBuffer struct {
	opts bufferOptions
	mu   sync.Mutex

	db     *bolt.DB
	dbPath string

	memory []Snapshot

	memoryOnlyNoPath bool
	lastBoltAttempt  time.Time
	keyIdentity      string

	// pendingOverflowLost acumula entradas perdidas (ENOSPC o poda FIFO H-010) para informar al backend.
	pendingOverflowLost int
	lastCapacityWarnAt  time.Time

	logMemoryOnlyOnce sync.Once

	// permaFailByUUID cuenta rechazos HTTP 400/422 consecutivos por UUID en drain.
	permaFailByUUID map[string]int

	// batchEndpointDisabled evita reintentar POST batch tras 404 (P15).
	batchEndpointDisabled bool
}

// setKeyIdentity habilita cifrado AES-256-GCM en disco (hardware_id del host).
func (b *localBuffer) setKeyIdentity(hardwareID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.keyIdentity = strings.TrimSpace(hardwareID)
}

// deriveBufferKey vive en `buffer_kdf.go` (Bloque F #9). Tras la
// migración a Argon2id, se usa el cache global `globalBufferKeyCache`
// para no pagar el coste de derivación (~80 ms) en cada acceso.

func encryptSnapshot(data, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("buffer: clave AES inválida (len=%d)", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcmNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, data, nil)
	out := make([]byte, 0, len(nonce)+len(sealed))
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

func decryptSnapshot(data, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("buffer: clave AES inválida (len=%d)", len(key))
	}
	if len(data) < gcmNonceSize {
		return nil, fmt.Errorf("buffer: ciphertext demasiado corto")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := data[:gcmNonceSize]
	ciphertext := data[gcmNonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

// encryptionKeyLocked devuelve la clave AES-256-GCM activa para CIFRAR (v3 Argon2id
// con salt por host, P9). Para descifrar, usar encryptionKeysLocked.
func (b *localBuffer) encryptionKeyLocked() []byte {
	if strings.TrimSpace(b.keyIdentity) == "" {
		return nil
	}
	v3, _, _ := globalBufferKeyCache.keysFor(normalizeBufferKeyIdentity(b.keyIdentity))
	return v3
}

// encryptionKeysLocked devuelve (v3, v2, v1). v3 cifra entradas nuevas; v2/v1
// solo descifran buffers pre-P9 / pre-Bloque F #9.
func (b *localBuffer) encryptionKeysLocked() (v3, v2, v1 []byte) {
	if strings.TrimSpace(b.keyIdentity) == "" {
		return nil, nil, nil
	}
	return globalBufferKeyCache.keysFor(normalizeBufferKeyIdentity(b.keyIdentity))
}

// encodeForDiskLocked envuelve el JSON crudo en el frame v2 (DEFLATE
// + magic byte de versión) y lo cifra con AES-256-GCM si hay llave
// activa. Si no hay llave (buffer en memoria sin hardware_id), aplica
// solo la compresión: el ataque de "lectura local del disco" no aplica
// porque no hay archivo persistido.
//
// Bloque D (compresión-en-disco):
//   - Antes: plain JSON → encrypt → bbolt.
//   - Ahora: plain JSON → flate compress + version byte → encrypt → bbolt.
//
// La compresión va ANTES del cifrado porque AES-GCM produce ciphertext
// pseudoaleatorio que el compresor no podría reducir. Ver
// `buffer_compression.go` para detalles del frame.
func (b *localBuffer) encodeForDiskLocked(plain []byte) ([]byte, error) {
	framed, err := compressForDisk(plain)
	if err != nil {
		return nil, err
	}
	key := b.encryptionKeyLocked()
	if key == nil {
		return framed, nil
	}
	return encryptSnapshot(framed, key)
}

// decodeFromDiskLocked invierte el camino: descifra (si hay llave) y
// descomprime el frame v2; soporta también frames v1 (JSON crudo
// post-cifrado, sin compresión) para migración silenciosa de buffers
// generados antes del Bloque D, y entradas LEGACY plaintext anteriores
// al cifrado (etapa muy temprana del agente).
//
// Política de migración:
//   - Entradas v2 (frame DEFLATE) → descifrar + descomprimir → JSON.
//   - Entradas v1 (frame raw post-AES) → descifrar + pasar tal cual.
//   - Entradas legacy plaintext sin cifrar → reconocer como JSON crudo
//     y registrarlo como `buffer_legacy` (la entrada se reenvía y se
//     elimina del bucket en el drain). Estas entradas solo existen en
//     hosts que se actualizaron desde una versión muy antigua del agente
//     sin pasar por re-encriptación intermedia.
func (b *localBuffer) decodeFromDiskLocked(stored []byte) ([]byte, error) {
	keyV3, keyV2, keyV1 := b.encryptionKeysLocked()
	if keyV3 == nil {
		// Sin cifrado: el `stored` PUEDE ser un frame v1/v2 (si la entrada
		// se escribió con buffer-sin-cifrado tras Bloque D) o JSON crudo
		// (legacy total). Probar primero el frame; si no se reconoce, asumir
		// JSON crudo.
		plain, recognized, derr := decompressFromDisk(stored)
		if derr != nil {
			return nil, derr
		}
		if recognized {
			return plain, nil
		}
		return stored, nil
	}
	// Con cifrado: v3 (salt por host) → v2 (Argon2 salt fijo) → v1 (SHA256).
	plain, keyIdx, err := decryptSnapshotWithKeyChain(stored, keyV3, keyV2, keyV1)
	if keyIdx > 0 {
		bufferKDFLegacyFallbackCount.Add(1)
	}
	if err == nil {
		// El descifrado fue OK. Aplicar capa de descompresión / detección de frame.
		out, recognized, derr := decompressFromDisk(plain)
		if derr != nil {
			return nil, derr
		}
		if recognized {
			return out, nil
		}
		// Frame no reconocido pero descifrado exitoso: es el formato más
		// antiguo (post-cifrado pero pre-Bloque D, sin magic byte) — el
		// payload completo es JSON crudo.
		return plain, nil
	}
	// El descifrado falló: puede ser una entrada LEGACY total (escrita antes
	// de habilitar cifrado en el agente). Si el stored es JSON crudo válido,
	// tratarla como legacy y dejar que drain la reenvíe + elimine.
	if json.Valid(stored) {
		logWarn("buffer_legacy", "buffer legacy entry, migrating", bufferLogFields(b.logPathForFields(), b.bufferModeLocked(), nil))
		return stored, nil
	}
	return nil, err
}

func effectiveBufferRetryInterval() time.Duration {
	if ns := bufferTestRetryIntervalNS.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return bufferRetryInterval
}

func newLocalBuffer(path string, opts ...bufferOptions) (*localBuffer, error) {
	b := &localBuffer{}
	if len(opts) > 0 {
		b.opts = opts[0]
	}
	resolved := strings.TrimSpace(path)
	if resolved == "" {
		resolved = strings.TrimSpace(defaultBufferDBPath)
	}
	if resolved == "" {
		b.memoryOnlyNoPath = true
		b.logMemoryOnlyNoPath()
		return b, nil
	}
	b.dbPath = resolved
	removeCanWriteProbeArtifact(b.dbPath)

	if err := os.MkdirAll(filepath.Dir(b.dbPath), 0o750); err != nil {
		logWarn("buffer_mkdir", "no se pudo crear directorio del buffer; probando ./arxont_buffer.db", bufferLogFields(b.dbPath, "bbolt", map[string]any{
			"error": err.Error(),
		}))
		fb := filepath.Join(".", fallbackBufferFileName)
		if canWrite(fb) {
			b.dbPath = fb
			_ = os.MkdirAll(filepath.Dir(b.dbPath), 0o750)
		} else {
			b.memoryOnlyNoPath = true
			b.logMemoryOnlyNoPath()
			return b, nil
		}
	}

	db, lockTimeout, err := openOrRecoverBolt(b.dbPath)
	if lockTimeout {
		logWarn("buffer_lock_timeout", "bbolt.Open excedió tiempo de bloqueo exclusivo; usando memoria hasta próximo intento", bufferLogFields(b.dbPath, "memory", map[string]any{
			"buffer_detail": "flock_timeout",
		}))
		b.lastBoltAttempt = time.Now()
		return b, nil
	}
	if err != nil {
		logError("buffer_open_fatal", "no se pudo abrir buffer tras recuperación; usando solo memoria", bufferLogFields(b.dbPath, "memory", map[string]any{
			"error": err.Error(),
		}))
		b.memoryOnlyNoPath = true
		b.lastBoltAttempt = time.Now()
		return b, nil
	}
	b.db = db
	if err := ensureSnapshotsBucket(b.db); err != nil {
		logError("buffer_bucket_init", "no se pudo crear bucket snapshots; usando solo memoria", bufferLogFields(b.dbPath, "memory", map[string]any{
			"error": err.Error(),
		}))
		_ = b.db.Close()
		b.db = nil
		return b, nil
	}
	b.loadBatchDisabledFromMeta()
	logInfo("buffer_ready", "buffer bbolt inicializado", bufferLogFields(b.dbPath, "bbolt", nil))
	return b, nil
}

func openOrRecoverBolt(path string) (db *bolt.DB, lockTimeout bool, err error) {
	db, err = openBoltExclusive(path)
	if err == nil {
		return db, false, nil
	}
	if errors.Is(err, bolt.ErrTimeout) || errors.Is(err, ErrBufferLockTimeout) {
		return nil, true, nil
	}

	logError("buffer_open_corrupt", "apertura bbolt falló; se archiva el fichero y se crea uno vacío", bufferLogFields(path, "bbolt", map[string]any{
		"error": err.Error(),
	}))
	backup, rerr := renameCorruptedBufferFile(path)
	if rerr != nil {
		logWarn("buffer_corrupt_rename_failed", "no se pudo renombrar buffer corrupto", bufferLogFields(path, "bbolt", map[string]any{
			"error": rerr.Error(),
		}))
	} else if backup != "" {
		logError("buffer_corrupt_recovered", "[ARXONT] ALERTA: Buffer local corrupto detectado. Snapshots pendientes perdidos. Archivo renombrado a: "+backup, bufferLogFields(path, "bbolt", map[string]any{
			"corrupted_path": backup,
			"action":         "recovered",
		}))
	}

	db, err = openBoltExclusive(path)
	if err == nil {
		logInfo("buffer_recovered_empty", "buffer bbolt recreado vacío tras incidente", bufferLogFields(path, "bbolt", nil))
		return db, false, nil
	}
	if errors.Is(err, bolt.ErrTimeout) || errors.Is(err, ErrBufferLockTimeout) {
		return nil, true, nil
	}
	return nil, false, err
}

func renameCorruptedBufferFile(dbPath string) (backup string, err error) {
	if _, statErr := os.Stat(dbPath); statErr != nil {
		if os.IsNotExist(statErr) {
			return "", nil
		}
		return "", statErr
	}
	backup = fmt.Sprintf("%s.corrupted.%d", dbPath, time.Now().UnixNano())
	if err := os.Rename(dbPath, backup); err != nil {
		return "", fmt.Errorf("renombrar DB buffer corrupta: %w", err)
	}
	return backup, nil
}

func (b *localBuffer) logMemoryOnlyNoPath() {
	b.logMemoryOnlyOnce.Do(func() {
		logError("buffer_memory_only", "no writable path for buffer, using memory only", bufferLogFields("(none)", "memory", map[string]any{
			"buffer_detail": "resolve_empty",
		}))
	})
}

func (b *localBuffer) logPathForFields() string {
	if b == nil {
		return ""
	}
	if b.dbPath != "" {
		return b.dbPath
	}
	if b.memoryOnlyNoPath {
		return "(memory-only)"
	}
	return ""
}

// bufferLogContext devuelve path y modo actuales para logs fuera del buffer (p. ej. arranque).
func (b *localBuffer) bufferLogContext() (path, mode string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.logPathForFields(), b.bufferModeLocked()
}

func (b *localBuffer) bufferModeLocked() string {
	if b.db == nil {
		return "memory"
	}
	if len(b.memory) > 0 {
		return "degraded"
	}
	return "bbolt"
}

func (b *localBuffer) tryReopenBoltLocked() {
	if b.db != nil || b.dbPath == "" || b.memoryOnlyNoPath {
		return
	}
	if time.Since(b.lastBoltAttempt) < effectiveBufferRetryInterval() {
		return
	}
	b.lastBoltAttempt = time.Now()

	db, lockTO, err := openOrRecoverBolt(b.dbPath)
	if lockTO {
		logWarn("buffer_lock_retry", "bbolt sigue bloqueado; permanece en memoria", bufferLogFields(b.logPathForFields(), "memory", nil))
		b.lastBoltAttempt = time.Now()
		return
	}
	if err != nil {
		logWarn("buffer_reopen_failed", "reapertura bbolt fallida", bufferLogFields(b.logPathForFields(), "memory", map[string]any{
			"error": err.Error(),
		}))
		return
	}
	b.db = db
	if err := ensureSnapshotsBucket(b.db); err != nil {
		logWarn("buffer_bucket_recreate", "no se pudo asegurar bucket tras reapertura", bufferLogFields(b.logPathForFields(), "memory", map[string]any{
			"error": err.Error(),
		}))
		_ = b.db.Close()
		b.db = nil
		return
	}
	if err := b.persistMemorySnapshotsToBoltLocked(); err != nil {
		logWarn("buffer_memory_flush", "no se pudo volcar memoria a bbolt tras reapertura", bufferLogFields(b.logPathForFields(), "degraded", map[string]any{
			"error": err.Error(),
		}))
		return
	}
	logInfo("buffer_mode_bbolt", "buffer recuperó persistencia bbolt y drenó memoria intermedia", bufferLogFields(b.logPathForFields(), "bbolt", map[string]any{
		"memory_drained": true,
	}))
}

func (b *localBuffer) persistMemorySnapshotsToBoltLocked() error {
	if b.db == nil || len(b.memory) == 0 {
		b.memory = b.memory[:0]
		return nil
	}
	batch := b.memory
	b.memory = nil
	base := time.Now().UnixNano()
	return bufferBoltUpdate(b.db, func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte(snapshotsBucketName))
		if bkt == nil {
			return fmt.Errorf("buffer: bucket %q inexistente", snapshotsBucketName)
		}
		for i := range batch {
			s := batch[i]
			if strings.TrimSpace(s.UUID) == "" {
				s.UUID = uuid.NewString()
			}
			jb, err := json.Marshal(s)
			if err != nil {
				return err
			}
			stored, err := b.encodeForDiskLocked(jb)
			if err != nil {
				return err
			}
			key := []byte(fmt.Sprintf("%0*d", nanoKeyWidth, base+int64(i)))
			if err := bkt.Put(key, stored); err != nil {
				return err
			}
		}
		return nil
	})
}

func (b *localBuffer) ensureBufferFileExistsLocked() {
	if b.dbPath == "" {
		return
	}
	if _, err := os.Stat(b.dbPath); err == nil || !os.IsNotExist(err) {
		return
	}
	logWarn("buffer_file_deleted", "buffer file deleted externally, recreating", bufferLogFields(b.dbPath, "degraded", map[string]any{
		"buffer_detail": "runtime_stat_enotexist",
	}))
	if b.db != nil {
		_ = b.db.Close()
		b.db = nil
	}
	if err := os.MkdirAll(filepath.Dir(b.dbPath), 0o750); err != nil {
		logError("buffer_recreate_mkdir", "no se pudo recrear directorio del buffer", bufferLogFields(b.dbPath, "memory", map[string]any{
			"error": err.Error(),
		}))
		return
	}
	db, lockTO, err := openOrRecoverBolt(b.dbPath)
	if lockTO || err != nil {
		logWarn("buffer_recreate_open", "buffer recreado en disco no disponible inmediatamente; memoria activa", bufferLogFields(b.dbPath, "memory", map[string]any{
			"error": errString(err),
		}))
		return
	}
	b.db = db
	if err := ensureSnapshotsBucket(b.db); err != nil {
		logError("buffer_recreate_bucket", "fallo asegurando bucket tras recreación", bufferLogFields(b.dbPath, "memory", map[string]any{
			"error": err.Error(),
		}))
		_ = b.db.Close()
		b.db = nil
		return
	}
	logInfo("buffer_recreated", "buffer en disco recreado (vacío) tras borrado externo", bufferLogFields(b.dbPath, "bbolt", nil))
}

func isNoSpaceErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ENOSPC) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "no space left on device") ||
		strings.Contains(s, "no space left") ||
		strings.Contains(s, "disk full") ||
		strings.Contains(s, "not enough space")
}

func (b *localBuffer) enqueueToMemoryLocked(s Snapshot) {
	if len(b.memory) >= bufferMemoryMaxItems {
		drop := len(b.memory) - bufferMemoryMaxItems + 1
		if drop > 0 {
			logWarn("buffer_memory_evict", "buffer en memoria lleno; descartando snapshots antiguos", bufferLogFields(b.logPathForFields(), b.bufferModeLocked(), map[string]any{
				"dropped": drop,
			}))
			b.memory = b.memory[drop:]
		}
	}
	b.memory = append(b.memory, s)
}

func (b *localBuffer) enqueue(snapshot Snapshot) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.tryReopenBoltLocked()
	b.ensureBufferFileExistsLocked()

	if strings.TrimSpace(snapshot.UUID) == "" {
		snapshot.UUID = uuid.NewString()
	}

	if b.db == nil {
		b.enqueueToMemoryLocked(snapshot)
		return nil
	}

	jsonBytes, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	stored, err := b.encodeForDiskLocked(jsonBytes)
	if err != nil {
		return err
	}

	key := snapshotKeyNano()
	err = bufferBoltUpdate(b.db, func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte(snapshotsBucketName))
		if bkt == nil {
			return fmt.Errorf("buffer: bucket %q inexistente", snapshotsBucketName)
		}
		if err := bkt.Put(key, stored); err != nil {
			return err
		}
		if err := b.trimBucketIfNeeded(bkt); err != nil {
			return err
		}
		trimKeysThreshold := b.opts.effectiveMaxKeys() * 3 / 4
		if countBucketKeys(bkt) > trimKeysThreshold {
			if err := b.trimBucketByLogicalBytesInTx(bkt); err != nil {
				return err
			}
		}
		b.maybeWarnBufferCapacityLocked(bkt)
		return nil
	})
	if err == nil {
		return nil
	}

	mode := b.bufferModeLocked()
	if isNoSpaceErr(err) {
		free := checkDiskSpace(b.dbPath)
		bufferLastDiskFreeBytesForTest.Store(free)
		lostOnDisk := 0
		if b.db != nil {
			_ = b.db.View(func(tx *bolt.Tx) error {
				bkt := tx.Bucket([]byte(snapshotsBucketName))
				if bkt != nil {
					lostOnDisk = countBucketKeys(bkt)
				}
				return nil
			})
		}
		if lostOnDisk > 0 {
			b.pendingOverflowLost += lostOnDisk
		}
		logWarn("buffer_fallback", "disco lleno — snapshots en disco no recuperables, usando RAM", bufferLogFields(b.logPathForFields(), "degraded", map[string]any{
			"error":                  err.Error(),
			"disk_free_bytes":        free,
			"overflow_entries_lost":  lostOnDisk,
			"pending_overflow_total": b.pendingOverflowLost,
		}))
	} else {
		logWarn("buffer_enqueue_disk_error", "fallo bbolt.Update; fallback a memoria", bufferLogFields(b.logPathForFields(), mode, map[string]any{
			"error": err.Error(),
		}))
	}
	b.enqueueToMemoryLocked(snapshot)
	return nil
}

func snapshotKeyNano() []byte {
	n := time.Now().UnixNano()
	return []byte(fmt.Sprintf("%0*d", nanoKeyWidth, n))
}

func ensureSnapshotsBucket(db *bolt.DB) error {
	return db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte(snapshotsBucketName))
		return err
	})
}

func (b *localBuffer) loadBatchDisabledFromMeta() {
	if b.db == nil {
		return
	}
	_ = b.db.View(func(tx *bolt.Tx) error {
		meta := tx.Bucket([]byte(metaBucketName))
		if meta == nil {
			return nil
		}
		if bytes.Equal(meta.Get([]byte(metaKeyBatchDisabled)), []byte("1")) {
			b.batchEndpointDisabled = true
		}
		return nil
	})
}

func (b *localBuffer) persistBatchDisabledLocked() error {
	if b.db == nil {
		return nil
	}
	return bufferBoltUpdate(b.db, func(tx *bolt.Tx) error {
		meta, err := tx.CreateBucketIfNotExists([]byte(metaBucketName))
		if err != nil {
			return err
		}
		return meta.Put([]byte(metaKeyBatchDisabled), []byte("1"))
	})
}

func (b *localBuffer) disableBatchEndpointLocked() {
	if b.batchEndpointDisabled {
		return
	}
	b.batchEndpointDisabled = true
	if err := b.persistBatchDisabledLocked(); err != nil {
		logWarn("buffer_batch_meta", "no se pudo persistir flag batch_disabled", bufferLogFields(b.logPathForFields(), b.bufferModeLocked(), map[string]any{
			"error": err.Error(),
		}))
	}
}

func (b *localBuffer) trimBucketByLogicalBytesInTx(bkt *bolt.Bucket) error {
	for iter := 0; iter < maxPruneIterations; iter++ {
		var sum int64
		if err := bkt.ForEach(func(k, v []byte) error {
			sum += int64(len(k) + len(v))
			return nil
		}); err != nil {
			return err
		}
		if sum <= b.opts.effectiveMaxBytes() {
			return nil
		}
		deleted, err := deleteOldestKeysInBucket(bkt, bufferTrimCount)
		if err != nil {
			return err
		}
		b.recordBufferTrimLocked(deleted)
	}
	return fmt.Errorf("buffer: poda por tamaño lógico alcanzó el máximo de iteraciones (%d)", maxPruneIterations)
}

func countBucketKeys(bkt *bolt.Bucket) int {
	n := 0
	_ = bkt.ForEach(func([]byte, []byte) error {
		n++
		return nil
	})
	return n
}

func effectiveMaxBufferKeysForTrim(opts bufferOptions) int {
	if v := bufferMaxKeysTestOverride.Load(); v > 0 {
		return int(v)
	}
	return opts.effectiveMaxKeys()
}

func (b *localBuffer) trimBucketIfNeeded(bkt *bolt.Bucket) error {
	limit := effectiveMaxBufferKeysForTrim(b.opts)
	for iter := 0; iter < maxPruneIterations; iter++ {
		if countBucketKeys(bkt) <= limit {
			return nil
		}
		deleted, err := deleteOldestKeysInBucket(bkt, bufferTrimCount)
		if err != nil {
			return err
		}
		b.recordBufferTrimLocked(deleted)
	}
	return fmt.Errorf("buffer: poda por claves alcanzó el máximo de iteraciones (%d)", maxPruneIterations)
}

// recordBufferTrimLocked registra pérdida por poda FIFO y avisa al operador (H-010).
func (b *localBuffer) recordBufferTrimLocked(trimmed int) {
	if trimmed <= 0 {
		return
	}
	b.pendingOverflowLost += trimmed
	logWarn("buffer_capacity_trim", "[ARXONT] Buffer offline lleno (~3 días de outage): telemetría antigua descartada; posible hueco en dashboard al reconectar.", bufferLogFields(b.logPathForFields(), b.bufferModeLocked(), map[string]any{
		"trimmed_snapshots":       trimmed,
		"pending_data_loss_total": b.pendingOverflowLost,
	}))
}

// maybeWarnBufferCapacityLocked emite aviso único por hora cuando el buffer supera 75 % (H-010).
func (b *localBuffer) maybeWarnBufferCapacityLocked(bkt *bolt.Bucket) {
	if bkt == nil {
		return
	}
	maxKeys := effectiveMaxBufferKeysForTrim(b.opts)
	count := countBucketKeys(bkt)
	if maxKeys <= 0 || count < int(float64(maxKeys)*bufferCapacityWarnRatio) {
		return
	}
	now := time.Now()
	if !b.lastCapacityWarnAt.IsZero() && now.Sub(b.lastCapacityWarnAt) < bufferCapacityWarnCooldown {
		return
	}
	b.lastCapacityWarnAt = now
	remaining := maxKeys - count
	if remaining < 0 {
		remaining = 0
	}
	estHours := float64(remaining*defaultIngestIntervalSec) / 3600.0
	pct := float64(count) * 100 / float64(maxKeys)
	logWarn("buffer_capacity_high", "[ARXONT] Buffer offline cerca del límite (~3 días): restablece conectividad con el backend para evitar pérdida de telemetría.", bufferLogFields(b.logPathForFields(), b.bufferModeLocked(), map[string]any{
		"capacity_percent":          fmt.Sprintf("%.0f", pct),
		"snapshots_buffered":        count,
		"max_snapshots":             maxKeys,
		"estimated_hours_remaining": fmt.Sprintf("%.1f", estHours),
	}))
}

// takePendingOverflowLost devuelve y resetea entradas perdidas por ENOSPC pendientes de informar al backend.
func (b *localBuffer) takePendingOverflowLost() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := b.pendingOverflowLost
	b.pendingOverflowLost = 0
	return n
}

func deleteOldestKeysInBucket(bkt *bolt.Bucket, maxDelete int) (int, error) {
	if maxDelete < 1 {
		return 0, nil
	}
	c := bkt.Cursor()
	var toDelete [][]byte
	k, _ := c.First()
	for k != nil && len(toDelete) < maxDelete {
		keyCopy := append([]byte(nil), k...)
		toDelete = append(toDelete, keyCopy)
		k, _ = c.Next()
	}
	for _, key := range toDelete {
		if err := bkt.Delete(key); err != nil {
			return 0, err
		}
	}
	return len(toDelete), nil
}

func (b *localBuffer) drain(sendFn func(payload []byte) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	for len(b.memory) > 0 {
		s := b.memory[0]
		b.memory = b.memory[1:]
		payload, err := json.Marshal(s)
		if err != nil {
			continue
		}
		if err := b.drainSendPayload(sendFn, payload); err != nil {
			b.memory = append([]Snapshot{s}, b.memory...)
			return err
		}
	}

	if b.db == nil {
		return nil
	}

	for {
		type row struct {
			key     []byte
			payload []byte
		}
		var batch []row
		err := b.db.View(func(tx *bolt.Tx) error {
			bkt := tx.Bucket([]byte(snapshotsBucketName))
			if bkt == nil {
				return nil
			}
			c := bkt.Cursor()
			k, v := c.First()
			for k != nil && len(batch) < drainReadBatchSize {
				batch = append(batch, row{
					key:     append([]byte(nil), k...),
					payload: append([]byte(nil), v...),
				})
				k, v = c.Next()
			}
			return nil
		})
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			return nil
		}

		var corruptKeys [][]byte
		var successKeys [][]byte
		var drainErr error

		for _, item := range batch {
			payload, decErr := b.decodeFromDiskLocked(item.payload)
			if decErr != nil {
				logWarn("buffer_drain_corrupt_entry", "no se pudo descifrar entrada del buffer; se omite y se eliminará", bufferLogFields(b.logPathForFields(), b.bufferModeLocked(), map[string]any{
					"key": string(item.key), "error": decErr.Error(),
				}))
				corruptKeys = append(corruptKeys, item.key)
				continue
			}
			if !json.Valid(payload) {
				logWarn("buffer_drain_corrupt_entry", "entrada del buffer no es JSON válido; se omite y se eliminará", bufferLogFields(b.logPathForFields(), b.bufferModeLocked(), map[string]any{
					"key": string(item.key),
				}))
				corruptKeys = append(corruptKeys, item.key)
				continue
			}
			var snap Snapshot
			if err := json.Unmarshal(payload, &snap); err != nil {
				logWarn("buffer_drain_corrupt_entry", "no se pudo deserializar snapshot; se omite y se eliminará", bufferLogFields(b.logPathForFields(), b.bufferModeLocked(), map[string]any{
					"key": string(item.key), "error": err.Error(),
				}))
				corruptKeys = append(corruptKeys, item.key)
				continue
			}
			if err := b.drainSendPayload(sendFn, payload); err != nil {
				drainErr = err
				break
			}
			successKeys = append(successKeys, item.key)
		}

		keysToDelete := append(successKeys, corruptKeys...)
		if len(keysToDelete) > 0 {
			if err := bufferBoltUpdate(b.db, func(tx *bolt.Tx) error {
				bkt := tx.Bucket([]byte(snapshotsBucketName))
				if bkt == nil {
					return nil
				}
				for _, key := range keysToDelete {
					if err := bkt.Delete(key); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return err
			}
		}

		if drainErr != nil {
			return drainErr
		}
	}
}

// drainBatched es la variante de `drain` con soporte de batching (#23).
//
// Estrategia:
//
//   - Acumula hasta `drainBatchSize` entradas por POST contra el endpoint
//     `/api/v1/agent/ingest-batch`. Cada batch viaja COMPRIMIDO (gzip,
//     vía `sendBatchFn` aguas arriba en `sender.go`).
//   - Si el backend NO conoce el endpoint (404 → `errBatchEndpointUnsupported`),
//     este drain y los siguientes caen a POST individuales (`batch_disabled` en
//     bucket meta bbolt). Cubre rolling-deploy sin re-probar batch cada ciclo (P15).
//   - Por cada slot de la respuesta evaluamos `batchItemRetainable`:
//     entradas "ok" / "rejected" se borran del buffer; entradas
//     "dropped/quota_*" se mantienen para reintento.
//
// Concurrencia: comparte el mismo lock que `drain`. NO se deben ejecutar
// ambos métodos en paralelo (cada uno asume control total del buffer).
func (b *localBuffer) drainBatched(
	ctx context.Context,
	sendBatchFn func(payloads [][]byte) ([]ingestBatchResultItem, error),
	sendOneFn func(payload []byte) error,
) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	useBatch := !b.batchEndpointDisabled

	// ---------- Pass 1: memoria intermedia (modo degradado) ----------
	for len(b.memory) > 0 {
		size := drainBatchSize
		if size > len(b.memory) {
			size = len(b.memory)
		}
		snaps := make([]Snapshot, size)
		copy(snaps, b.memory[:size])
		b.memory = b.memory[size:]

		payloads := make([][]byte, 0, size)
		validIdx := make([]int, 0, size)
		for i, s := range snaps {
			p, err := json.Marshal(s)
			if err != nil {
				// Entrada en memoria con JSON inválido: descartar.
				// El log es ruidoso en path normal; lo dejamos a debug.
				continue
			}
			payloads = append(payloads, p)
			validIdx = append(validIdx, i)
		}
		if len(payloads) == 0 {
			continue
		}

		if useBatch {
			results, err := sendBatchFn(payloads)
			if errors.Is(err, errBatchEndpointUnsupported) {
				b.disableBatchEndpointLocked()
				useBatch = false
				// Re-encolar TODOS los snapshots de este batch y reintentar
				// en este mismo loop por el path individual.
				b.memory = append(snaps, b.memory...)
				continue
			}
			if err != nil {
				drainWaitAfterRateLimit(ctx, err)
				// Re-encolar todos al frente y abortar.
				b.memory = append(snaps, b.memory...)
				return err
			}
			// Procesar resultados — re-encolar los retainable.
			var retained []Snapshot
			for i, res := range results {
				if batchItemRetainable(res) {
					retained = append(retained, snaps[validIdx[i]])
				}
			}
			if len(retained) > 0 {
				b.memory = append(retained, b.memory...)
				return fmt.Errorf("drain: %d snapshots retenidos por backend (reintento posterior)", len(retained))
			}
			if err := drainPaceBetweenBatches(ctx); err != nil {
				return err
			}
			continue
		}

		// Path individual: dispara un POST por payload hasta primer fallo.
		// Los snapshots restantes vuelven al frente para preservar FIFO.
		for i, p := range payloads {
			if err := b.drainSendPayload(sendOneFn, p); err != nil {
				drainWaitAfterRateLimit(ctx, err)
				remaining := make([]Snapshot, 0, size-validIdx[i])
				for j := i; j < len(validIdx); j++ {
					remaining = append(remaining, snaps[validIdx[j]])
				}
				b.memory = append(remaining, b.memory...)
				return err
			}
		}
		if err := drainPaceBetweenBatches(ctx); err != nil {
			return err
		}
	}

	if b.db == nil {
		return nil
	}

	// ---------- Pass 2: disco (bbolt) ----------
	for {
		type row struct {
			key     []byte
			payload []byte
		}
		var batch []row
		err := b.db.View(func(tx *bolt.Tx) error {
			bkt := tx.Bucket([]byte(snapshotsBucketName))
			if bkt == nil {
				return nil
			}
			c := bkt.Cursor()
			k, v := c.First()
			for k != nil && len(batch) < drainBatchSize {
				batch = append(batch, row{
					key:     append([]byte(nil), k...),
					payload: append([]byte(nil), v...),
				})
				k, v = c.Next()
			}
			return nil
		})
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			return nil
		}

		// Decodificar todas las entradas; las corruptas se eliminan al
		// final del bucket pass independientemente del éxito del batch.
		var corruptKeys [][]byte
		decoded := make([][]byte, 0, len(batch))
		keysForDecoded := make([][]byte, 0, len(batch))
		for _, item := range batch {
			payload, decErr := b.decodeFromDiskLocked(item.payload)
			if decErr != nil {
				logWarn("buffer_drain_corrupt_entry", "no se pudo descifrar entrada del buffer; se omite y se eliminará", bufferLogFields(b.logPathForFields(), b.bufferModeLocked(), map[string]any{
					"key": string(item.key), "error": decErr.Error(),
				}))
				corruptKeys = append(corruptKeys, item.key)
				continue
			}
			if !json.Valid(payload) {
				logWarn("buffer_drain_corrupt_entry", "entrada del buffer no es JSON válido; se omite y se eliminará", bufferLogFields(b.logPathForFields(), b.bufferModeLocked(), map[string]any{
					"key": string(item.key),
				}))
				corruptKeys = append(corruptKeys, item.key)
				continue
			}
			decoded = append(decoded, payload)
			keysForDecoded = append(keysForDecoded, item.key)
		}

		// Borrar SIEMPRE las entradas corruptas (no las reenviamos).
		if len(corruptKeys) > 0 {
			if err := bufferBoltUpdate(b.db, func(tx *bolt.Tx) error {
				bkt := tx.Bucket([]byte(snapshotsBucketName))
				if bkt == nil {
					return nil
				}
				for _, key := range corruptKeys {
					if err := bkt.Delete(key); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return err
			}
		}

		if len(decoded) == 0 {
			continue // ronda hecha solo de corruptas; siguiente página.
		}

		var keysToDelete [][]byte
		var drainErr error

		if useBatch {
			results, err := sendBatchFn(decoded)
			if errors.Is(err, errBatchEndpointUnsupported) {
				b.disableBatchEndpointLocked()
				useBatch = false
				// Procesar este mismo batch por el path individual abajo.
			} else if err != nil {
				drainWaitAfterRateLimit(ctx, err)
				return err
			} else {
				if len(results) != len(decoded) {
					return fmt.Errorf("drain: respuesta batch tamaño inesperado (sent=%d got=%d)", len(decoded), len(results))
				}
				for i, res := range results {
					if !batchItemRetainable(res) {
						keysToDelete = append(keysToDelete, keysForDecoded[i])
					}
				}
				// Si hay retenidos, paramos la página: el siguiente ciclo lo intentará.
				if len(keysToDelete) < len(decoded) {
					drainErr = fmt.Errorf("drain: %d snapshots retenidos por backend (reintento posterior)", len(decoded)-len(keysToDelete))
				}
			}
		}

		// Fallback individual: se ejecuta cuando useBatch=false (acabamos de
		// detectarlo arriba O ya estábamos en él).
		if !useBatch {
			for i, p := range decoded {
				if err := b.drainSendPayload(sendOneFn, p); err != nil {
					drainWaitAfterRateLimit(ctx, err)
					drainErr = err
					break
				}
				keysToDelete = append(keysToDelete, keysForDecoded[i])
			}
		}

		if len(keysToDelete) > 0 {
			if err := bufferBoltUpdate(b.db, func(tx *bolt.Tx) error {
				bkt := tx.Bucket([]byte(snapshotsBucketName))
				if bkt == nil {
					return nil
				}
				for _, key := range keysToDelete {
					if err := bkt.Delete(key); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return err
			}
		}

		if drainErr != nil {
			drainWaitAfterRateLimit(ctx, drainErr)
			return drainErr
		}
		if err := drainPaceBetweenBatches(ctx); err != nil {
			return err
		}
	}
}

func (b *localBuffer) bucketKeyCount() (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.db == nil {
		return 0, nil
	}
	var n int
	err := b.db.View(func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte(snapshotsBucketName))
		if bkt == nil {
			return nil
		}
		n = countBucketKeys(bkt)
		return nil
	})
	return n, err
}

// bucketKeysSorted devuelve las claves del bucket de snapshots ordenadas.
// Helper de diagnóstico interno (usable desde `--diag` futuro o desde
// debug tooling). No se invoca desde el hot-path actual.
//
//nolint:unused // helper de inspección preparado para tooling de debug
func (b *localBuffer) bucketKeysSorted() ([][]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.db == nil {
		return nil, nil
	}
	var keys [][]byte
	err := b.db.View(func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte(snapshotsBucketName))
		if bkt == nil {
			return nil
		}
		c := bkt.Cursor()
		for k, _ := c.First(); k != nil; k, _ = c.Next() {
			keys = append(keys, append([]byte(nil), k...))
		}
		return nil
	})
	return keys, err
}

func (b *localBuffer) pendingCountAndApproxBytes() (int, int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(b.memory)
	var bytes int64
	for _, s := range b.memory {
		if jb, err := json.Marshal(s); err == nil {
			bytes += int64(len(jb))
		}
	}
	if b.db != nil {
		var diskN int
		_ = b.db.View(func(tx *bolt.Tx) error {
			bkt := tx.Bucket([]byte(snapshotsBucketName))
			if bkt == nil {
				return nil
			}
			diskN = countBucketKeys(bkt)
			return nil
		})
		n += diskN
		bytes += int64(diskN) * 7168
	}
	return n, bytes
}

func (b *localBuffer) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.db == nil {
		return nil
	}
	// Sync antes de Close reduce pérdida de snapshots pendientes ante SIGTERM (no cubre kill -9).
	if syncErr := b.db.Sync(); syncErr != nil {
		logWarn("buffer_sync_close", "fsync del buffer bbolt antes de cerrar falló", bufferLogFields(b.logPathForFields(), b.bufferModeLocked(), map[string]any{
			"error": syncErr.Error(),
		}))
	}
	err := b.db.Close()
	b.db = nil
	return err
}

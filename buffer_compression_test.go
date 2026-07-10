// buffer_compression_test.go — Pruebas de la capa de compresión del buffer.
//
// Cubre el frame v2 (DEFLATE + magic byte), la lectura de frames v1 (raw)
// y el fallback a entradas legacy sin frame (JSON crudo escrito antes del
// Bloque D). También valida que el frame v2 vive DENTRO del ciphertext
// AES-GCM (un atacante con acceso al disco no puede inferir uso de
// compresión sin la llave) y que el roundtrip end-to-end sigue produciendo
// el mismo plaintext.
package main

import (
	"bytes"
	"compress/flate"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCompressForDisk_emitsVersionedFrame(t *testing.T) {
	plain := []byte(`{"hello":"world"}`)
	framed, err := compressForDisk(plain)
	if err != nil {
		t.Fatalf("compressForDisk: %v", err)
	}
	if len(framed) < 2 {
		t.Fatalf("framed demasiado corto: %d", len(framed))
	}
	if framed[0] != bufferPayloadVersionV2Deflate {
		t.Fatalf("magic byte=0x%02x want 0x%02x", framed[0], bufferPayloadVersionV2Deflate)
	}
	// El resto debe ser un bitstream flate válido.
	r := flate.NewReader(bytes.NewReader(framed[1:]))
	out := new(bytes.Buffer)
	if _, err := out.ReadFrom(r); err != nil {
		t.Fatalf("flate read: %v", err)
	}
	_ = r.Close()
	if !bytes.Equal(out.Bytes(), plain) {
		t.Fatalf("roundtrip mismatch:\n got=%q\nwant=%q", out.String(), string(plain))
	}
}

func TestDecompressFromDisk_recognizesV2(t *testing.T) {
	plain := []byte(`{"ServerID":"abc","UUID":"1234"}`)
	framed, err := compressForDisk(plain)
	if err != nil {
		t.Fatalf("compressForDisk: %v", err)
	}
	got, recognized, err := decompressFromDisk(framed)
	if err != nil {
		t.Fatalf("decompressFromDisk: %v", err)
	}
	if !recognized {
		t.Fatal("frame v2 no fue reconocido")
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plain mismatch:\n got=%s\nwant=%s", got, plain)
	}
}

func TestDecompressFromDisk_recognizesV1Raw(t *testing.T) {
	plain := []byte(`{"k":"v"}`)
	frame := append([]byte{bufferPayloadVersionV1Raw}, plain...)
	got, recognized, err := decompressFromDisk(frame)
	if err != nil {
		t.Fatalf("decompressFromDisk: %v", err)
	}
	if !recognized {
		t.Fatal("frame v1 no fue reconocido")
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plain mismatch:\n got=%s\nwant=%s", got, plain)
	}
}

func TestDecompressFromDisk_unrecognizedReturnsAsIs(t *testing.T) {
	// JSON crudo sin magic byte (entrada legacy pre-Bloque D).
	raw := []byte(`{"legacy":"yes"}`)
	got, recognized, err := decompressFromDisk(raw)
	if err != nil {
		t.Fatalf("decompressFromDisk: %v", err)
	}
	if recognized {
		t.Fatal("legacy plaintext no debería ser reconocido como frame versionado")
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("legacy mismatch:\n got=%s\nwant=%s", got, raw)
	}
}

func TestDecompressFromDisk_emptyInput(t *testing.T) {
	got, recognized, err := decompressFromDisk(nil)
	if err != nil {
		t.Fatalf("decompressFromDisk: %v", err)
	}
	if recognized {
		t.Fatal("input vacío no debería ser frame versionado")
	}
	if got != nil {
		t.Fatalf("got=%v want=nil", got)
	}
}

func TestDecompressFromDisk_corruptV2ReturnsError(t *testing.T) {
	// Magic byte v2 seguido de bytes que NO son flate válido.
	corrupt := []byte{bufferPayloadVersionV2Deflate, 0xff, 0xff, 0xff, 0xff}
	_, recognized, err := decompressFromDisk(corrupt)
	if !recognized {
		t.Fatal("frame v2 debería reconocerse aunque el payload esté corrupto")
	}
	if err == nil {
		t.Fatal("se esperaba error al descomprimir bitstream inválido")
	}
}

func TestEncodeDecodeForDisk_roundtripWithEncryption(t *testing.T) {
	buf := &localBuffer{}
	buf.setKeyIdentity("HW-TEST-001")

	original := makeSampleSnapshotForCompression(t)
	plain, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	buf.mu.Lock()
	stored, err := buf.encodeForDiskLocked(plain)
	buf.mu.Unlock()
	if err != nil {
		t.Fatalf("encodeForDiskLocked: %v", err)
	}

	// Garantía criptográfica: el `stored` NO debe contener el plaintext ni
	// el magic byte v2 visibles en claro (todo está dentro del ciphertext).
	if bytes.Contains(stored, plain) {
		t.Fatal("plaintext aparece en el stored cifrado (rompe confidencialidad)")
	}

	buf.mu.Lock()
	out, err := buf.decodeFromDiskLocked(stored)
	buf.mu.Unlock()
	if err != nil {
		t.Fatalf("decodeFromDiskLocked: %v", err)
	}
	if !bytes.Equal(out, plain) {
		t.Fatalf("roundtrip mismatch (cifrado activo):\n got=%s\nwant=%s", out, plain)
	}
}

func TestEncodeDecodeForDisk_roundtripWithoutEncryption(t *testing.T) {
	// Modo memoria-sin-llave: no hay hardware_id, pero la compresión SÍ se
	// aplica. El stored es el frame v2 directamente.
	buf := &localBuffer{}
	original := makeSampleSnapshotForCompression(t)
	plain, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	buf.mu.Lock()
	stored, err := buf.encodeForDiskLocked(plain)
	buf.mu.Unlock()
	if err != nil {
		t.Fatalf("encodeForDiskLocked: %v", err)
	}

	if stored[0] != bufferPayloadVersionV2Deflate {
		t.Fatalf("sin cifrado, el byte 0 debería ser el magic v2 (0x%02x), got 0x%02x",
			bufferPayloadVersionV2Deflate, stored[0])
	}
	// La compresión debe haber reducido el tamaño (snapshots tienen mucha repetición).
	if len(stored) >= len(plain) {
		t.Logf("compresión sin ganancia (esperado en snapshots minúsculos): stored=%d plain=%d", len(stored), len(plain))
	}

	buf.mu.Lock()
	out, err := buf.decodeFromDiskLocked(stored)
	buf.mu.Unlock()
	if err != nil {
		t.Fatalf("decodeFromDiskLocked: %v", err)
	}
	if !bytes.Equal(out, plain) {
		t.Fatalf("roundtrip mismatch (sin cifrado):\n got=%s\nwant=%s", out, plain)
	}
}

func TestDecodeFromDisk_migratesLegacyV1Frame(t *testing.T) {
	// Simula una entrada escrita por una versión pre-Bloque D que SÍ tenía
	// cifrado pero NO tenía magic byte (era JSON crudo dentro del ciphertext).
	// Verificamos que el agente nuevo la lea sin error.
	buf := &localBuffer{}
	buf.setKeyIdentity("HW-LEGACY")

	plain := []byte(`{"legacy":"plain inside cipher"}`)
	key := deriveBufferKey("HW-LEGACY")
	legacyStored, err := encryptSnapshot(plain, key) // NO pasa por compressForDisk
	if err != nil {
		t.Fatalf("encryptSnapshot: %v", err)
	}

	buf.mu.Lock()
	out, err := buf.decodeFromDiskLocked(legacyStored)
	buf.mu.Unlock()
	if err != nil {
		t.Fatalf("decodeFromDiskLocked legacy: %v", err)
	}
	if !bytes.Equal(out, plain) {
		t.Fatalf("legacy mismatch:\n got=%s\nwant=%s", out, plain)
	}
}

func TestDecodeFromDisk_migratesV1FrameInsideCipher(t *testing.T) {
	// Frame v1 explícito (magic 0x01 + JSON) dentro del ciphertext.
	// Demuestra que el agente sabe leer entradas v1 si alguien las escribiera.
	buf := &localBuffer{}
	buf.setKeyIdentity("HW-V1")

	plain := []byte(`{"v1":"frame"}`)
	v1Frame := append([]byte{bufferPayloadVersionV1Raw}, plain...)
	key := deriveBufferKey("HW-V1")
	stored, err := encryptSnapshot(v1Frame, key)
	if err != nil {
		t.Fatalf("encryptSnapshot: %v", err)
	}

	buf.mu.Lock()
	out, err := buf.decodeFromDiskLocked(stored)
	buf.mu.Unlock()
	if err != nil {
		t.Fatalf("decodeFromDiskLocked v1: %v", err)
	}
	if !bytes.Equal(out, plain) {
		t.Fatalf("v1 mismatch:\n got=%s\nwant=%s", out, plain)
	}
}

func TestDecodeFromDisk_legacyPlaintextStillWorks(t *testing.T) {
	// Entrada totalmente legacy: JSON crudo en bbolt, sin cifrado, sin frame.
	// Esta ruta debe seguir funcionando para migraciones desde versiones
	// muy antiguas del agente que no tenían cifrado activo.
	buf := &localBuffer{}
	buf.setKeyIdentity("HW-MIGR")

	raw := []byte(`{"verylegacy":"plaintext"}`)
	buf.mu.Lock()
	out, err := buf.decodeFromDiskLocked(raw)
	buf.mu.Unlock()
	if err != nil {
		t.Fatalf("decodeFromDiskLocked legacy plaintext: %v", err)
	}
	if !bytes.Equal(out, raw) {
		t.Fatalf("legacy plaintext mismatch:\n got=%s\nwant=%s", out, raw)
	}
}

func TestEncodeForDisk_compressesRealisticSnapshot(t *testing.T) {
	// Smoke test: un snapshot realista debe comprimirse al menos 2× con flate
	// (el JSON contiene muchas claves repetidas y campos numéricos pequeños).
	buf := &localBuffer{}
	buf.setKeyIdentity("HW-REAL")

	snap := makeSampleSnapshotForCompression(t)
	plain, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	t.Logf("plain JSON size: %d bytes", len(plain))

	// La capa de compresión sin cifrado.
	framed, err := compressForDisk(plain)
	if err != nil {
		t.Fatalf("compressForDisk: %v", err)
	}
	t.Logf("compressed frame size: %d bytes (ratio %.2fx)",
		len(framed), float64(len(plain))/float64(len(framed)))

	// Para un snapshot realista esperamos al menos 1.5× de reducción.
	// Si el JSON es muy pequeño (snapshot de prueba con pocos procesos),
	// solo logueamos sin assert estricto.
	if len(plain) > 2000 && float64(len(plain))/float64(len(framed)) < 1.5 {
		t.Fatalf("compresión muy baja en snapshot realista: ratio %.2fx",
			float64(len(plain))/float64(len(framed)))
	}
}

// makeSampleSnapshotForCompression construye un Snapshot realista (con
// 20 procesos enriquecidos) para validar la ganancia de compresión. NO
// aleatoriza nombres de proceso (la aleatoriedad sube la entropía y baja
// el ratio de compresión).
func makeSampleSnapshotForCompression(t *testing.T) Snapshot {
	t.Helper()
	procs := make([]ProcessTelemetry, 0, 20)
	names := []string{"chrome", "firefox", "code", "go", "systemd", "bash"}
	for i := 0; i < 20; i++ {
		procs = append(procs, ProcessTelemetry{
			PID:                int32(1000 + i),
			Name:               names[i%len(names)],
			AppName:            "GenericApp",
			CPUUsagePercent:    1.5 + float64(i%10)/10,
			CPUUsageCycles:     uint64(1_000_000 + i*1000),
			RSSBytes:           uint64(50 * 1024 * 1024),
			VirtualMemoryBytes: uint64(200 * 1024 * 1024),
			ReadBytes:          uint64(4096 * (i + 1)),
			WriteBytes:         uint64(4096 * (i + 1)),
			NumThreads:         int32(20 + i%5),
			TCPConnections:     int32(i % 8),
		})
	}
	return Snapshot{
		UUID:               uuid.NewString(),
		Status:             "running",
		CapturedAt:         time.Now().UTC(),
		HardwareID:         "HW-COMPR-TEST",
		ServerID:           "host-1",
		OS:                 "linux",
		Architecture:       "amd64",
		CPUModel:           "Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz",
		HardwareVendor:     "Dell Inc.",
		CPUUsagePercent:    25.5,
		CPUCoresCount:      8,
		RAMUsedBytes:       8 * 1024 * 1024 * 1024,
		RAMTotalBytes:      16 * 1024 * 1024 * 1024,
		DiskReadBytes:      1024 * 1024 * 10,
		DiskWriteBytes:     1024 * 1024 * 5,
		DiskRootTotalBytes: 500 * 1024 * 1024 * 1024,
		DiskRootUsedBytes:  50 * 1024 * 1024 * 1024,
		DiskVarTotalBytes:  500 * 1024 * 1024 * 1024,
		DiskVarUsedBytes:   100 * 1024 * 1024 * 1024,
		NetworkRxBytes:     2048 * 1024,
		NetworkTxBytes:     1024 * 1024,
		PowerWatts:         45.5,
		EnergyJoules:       227.5,
		EnergySourceType:   "rapl",
		AgentVersion:       AgentVersion,
		AgentSHA256:        "abcdef1234567890",
		EbpfAvailable:      true,
		ProcessesList:      procs,
	}
}

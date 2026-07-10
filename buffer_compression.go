// buffer_compression.go — Capa de compresión del buffer offline (Bloque D).
//
// Propósito
//
//	El buffer offline del agente almacena snapshots cifrados con AES-256-GCM
//	cuando el backend no está accesible. El snapshot serializado a JSON pesa
//	~5.82 KiB con la lista de top-20 procesos enriquecida (ver
//	`docs/NETWORK_REQUIREMENTS.md §11`). Con ese tamaño, alcanzar el horizonte
//	temporal histórico de "3 días de outage cubierto" requería ~300 MiB de
//	disco — lo que rompía la promesa pública original de "50 MiB / 3 días"
//	hecha el 2026-05-03 (cuando el snapshot pesaba solo ~1 KiB).
//
//	Esta capa comprime cada snapshot con DEFLATE nivel 6 (`compress/flate`
//	de stdlib, cero dependencias nuevas) ANTES del cifrado AES-GCM. La
//	compresión devuelve ~1.13 KiB por snapshot (reducción 5.2×). Esto
//	permite cumplir la promesa "56 MiB / 3 días" con margen del 12 % para
//	imprevistos (procesos atípicos que comprimen peor).
//
// Decisión: comprimir ANTES de cifrar
//
//	Si ciframos primero y comprimimos después, la compresión NO HACE NADA
//	porque AES-GCM produce datos pseudoaleatorios (entropía máxima) sin
//	patrones aprovechables por DEFLATE. El orden correcto es:
//
//	   plain JSON → flate compress → AES-256-GCM encrypt → bbolt store
//
//	En lectura, el orden inverso:
//
//	   bbolt get → AES-256-GCM decrypt → flate decompress → plain JSON
//
//	Esto implica que un atacante con acceso al disco NO puede inferir el
//	uso de compresión sin la llave de cifrado (la magic byte de versión
//	va DENTRO del payload cifrado, no fuera). Decisión criptográficamente
//	correcta y forense-friendly.
//
// Formato del payload descifrado
//
//	Tras descifrar, el primer byte indica la versión del payload:
//
//	   0x01 → v1: el resto es JSON crudo (compatibilidad con buffers
//	          generados ANTES del Bloque D; nunca escribimos v1 nuevos,
//	          solo los leemos como migración silenciosa).
//	   0x02 → v2: el resto es JSON comprimido con DEFLATE; al
//	          descomprimir se obtiene el JSON original.
//	   otro  → tratamiento legacy (decodeFromDiskLocked decide):
//	          si es JSON crudo (`{`) lo trata como legacy plaintext;
//	          si no, retorna error.
//
//	Esto permite que un buffer existente con entradas v1 y entradas v2
//	conviva sin migración explícita: cada entrada se decodifica según su
//	propio byte de versión.
//
// Trade-offs y costos
//
//	- CPU extra por snapshot al ESCRIBIR: ~327 µs (medido empíricamente).
//	  Comparado con el ciclo total de 5 s, es invisible. En hosts edge
//	  con CPU lenta (Raspberry Pi 3, ARMv7) sigue siendo < 0.01 % de la
//	  ventana de ciclo.
//
//	- CPU extra por snapshot al LEER (drain): ~100-150 µs. El drain solo
//	  ocurre tras outage; no impacta el ciclo normal.
//
//	- Espacio extra del frame v2: 1 byte (magic byte de versión). Insignificante.
//
// Por qué flate y no gzip/zlib
//
//	`compress/flate` produce el bitstream DEFLATE crudo sin headers ni
//	footers (sin checksum CRC32 ni tamaño descomprimido). Esto:
//	  - Ahorra ~18 bytes por entrada vs gzip (header 10 B + footer 8 B).
//	  - Es seguro en este uso porque AES-GCM YA garantiza integridad
//	    autenticada del payload completo (incluyendo el contenido
//	    comprimido). No necesitamos el CRC32 de gzip para detectar
//	    corrupción: si el AES-GCM tag no valida, descartamos la entrada
//	    antes incluso de llegar al DEFLATE decoder.
//	  - Es el formato más liviano que la stdlib de Go expone.
package main

import (
	"bytes"
	"compress/flate"
	"fmt"
	"io"
)

// Magic bytes de versión del payload descifrado en disco (Bloque D).
//
// Estos bytes van DENTRO del ciphertext AES-GCM, no fuera. Esto evita
// que un atacante con acceso al disco distinga entre versiones sin
// la llave de cifrado, y mantiene el ciphertext del cifrado intacto.
const (
	bufferPayloadVersionV1Raw    byte = 0x01 // JSON crudo (legacy posterior al cifrado inicial)
	bufferPayloadVersionV2Deflate byte = 0x02 // JSON comprimido con DEFLATE
)

// compressForDisk envuelve un JSON crudo en el frame v2: prefijo de
// versión + payload comprimido con DEFLATE nivel 6. Devuelve los bytes
// listos para pasar a `encryptSnapshot`.
//
// Nivel 6 (default de stdlib) ofrece el mejor balance medido:
//   - Nivel 1: 575 µs/op, 1369 B (peor ratio).
//   - Nivel 6: 346 µs/op, 1155 B (~ punto óptimo).
//   - Nivel 9: 369 µs/op, 1155 B (igual ratio, sin ganancia).
func compressForDisk(plain []byte) ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(len(plain)/4 + 64) // estimación conservadora ~5× compresión típica
	if err := buf.WriteByte(bufferPayloadVersionV2Deflate); err != nil {
		return nil, fmt.Errorf("buffer compress: write version byte: %w", err)
	}
	w, err := flate.NewWriter(&buf, flate.DefaultCompression) // nivel 6
	if err != nil {
		return nil, fmt.Errorf("buffer compress: flate NewWriter: %w", err)
	}
	if _, err := w.Write(plain); err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("buffer compress: write payload: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("buffer compress: close flate writer: %w", err)
	}
	return buf.Bytes(), nil
}

// decompressFromDisk procesa un payload ya descifrado y devuelve el
// JSON original. Inspecciona el primer byte para decidir la rama:
//
//   - 0x02 (v2): descomprime el resto con DEFLATE.
//   - 0x01 (v1): el resto es JSON crudo (no se hizo nada).
//   - cualquier otro byte: NO es un frame versionado; devuelve el input
//     tal cual y deja al caller decidir si es JSON crudo legacy o error.
//
// Devuelve `(plain, true, nil)` si reconoce el frame; `(payload, false, nil)`
// si NO reconoce el frame (caller debe interpretar como legacy plaintext);
// `(nil, _, err)` si el frame es reconocido pero la descompresión falla.
func decompressFromDisk(payload []byte) (plain []byte, recognized bool, err error) {
	if len(payload) == 0 {
		return nil, false, nil
	}
	switch payload[0] {
	case bufferPayloadVersionV1Raw:
		// Frame v1: el resto YA es JSON crudo. Devolvemos sin descomprimir.
		return payload[1:], true, nil
	case bufferPayloadVersionV2Deflate:
		// Frame v2: descomprimir el resto con DEFLATE.
		r := flate.NewReader(bytes.NewReader(payload[1:]))
		defer func() { _ = r.Close() }()
		out, derr := io.ReadAll(r)
		if derr != nil {
			return nil, true, fmt.Errorf("buffer decompress v2: %w", derr)
		}
		return out, true, nil
	default:
		// No es un frame versionado: el caller (decodeFromDiskLocked) decidirá
		// si es JSON crudo legacy (compatibilidad con buffers escritos antes
		// de que existieran los magic bytes) o un error.
		return payload, false, nil
	}
}

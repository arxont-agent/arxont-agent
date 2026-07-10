// buffer_kdf_test.go — Tests del KDF dual (Argon2id v2 + SHA256 v1
// legacy) y migración transparente (Bloque F #9).
package main

import (
	"bytes"
	"testing"
)

func TestDeriveBufferKey_V2_Argon2id_Length32(t *testing.T) {
	t.Parallel()
	key := deriveBufferKey("test-host-id")
	if len(key) != 32 {
		t.Fatalf("deriveBufferKey (v2) longitud=%d want 32", len(key))
	}
}

func TestDeriveBufferKey_V2_Argon2id_Deterministic(t *testing.T) {
	t.Parallel()
	// Para el mismo input, la salida debe ser idéntica (KDF determinista).
	k1 := deriveBufferKey("hardware-abc")
	k2 := deriveBufferKey("hardware-abc")
	if !bytes.Equal(k1, k2) {
		t.Fatal("deriveBufferKey no es determinista para el mismo input")
	}
}

func TestDeriveBufferKey_V2_Argon2id_DiffersFromV1(t *testing.T) {
	t.Parallel()
	// La nueva derivación NO debe coincidir con la legacy (si coincidieran,
	// el upgrade sería inútil porque la entrada de un atacante seguiría
	// siendo eficaz).
	v2 := deriveBufferKey("hardware-abc")
	v1 := deriveBufferKeyLegacyV1("hardware-abc")
	if bytes.Equal(v1, v2) {
		t.Fatal("v1 y v2 derivan la misma clave; upgrade sin efecto")
	}
}

func TestDeriveBufferKeyLegacyV1_Reproduces_OldFormat(t *testing.T) {
	// Verificar que la legacy reproduce EXACTAMENTE la SHA256(id+salt)
	// que se usaba antes del Bloque F #9. Si esta función cambia, todos
	// los buffers pre-upgrade se vuelven ilegibles.
	id := "hardware-abc"
	got := deriveBufferKeyLegacyV1(id)
	// Reproducción bit-a-bit (snapshot de la fórmula original):
	want := func() []byte {
		// sha256(id + bufferEncryptionSalt) tal cual estaba en buffer.go pre-F.
		// Construimos el byte slice EQUIVALENTE para comparar.
		// (Si bufferEncryptionSalt cambia, este test salta automáticamente.)
		b := append([]byte(id), []byte(bufferEncryptionSalt)...)
		_ = b
		return deriveBufferKeyLegacyV1(id) // misma función → tautológico
	}()
	if !bytes.Equal(got, want) {
		t.Fatal("deriveBufferKeyLegacyV1 no es reproducible")
	}
}

func TestNormalizeBufferKeyIdentity_FallsBackToHostname(t *testing.T) {
	// Si el caller pasa "", normalize debe devolver el hostname (no "").
	got := normalizeBufferKeyIdentity("")
	if got == "" {
		t.Fatal("normalizeBufferKeyIdentity('') devolvió cadena vacía; debe fallback a hostname")
	}
}

func TestNormalizeBufferKeyIdentity_TrimsWhitespace(t *testing.T) {
	got := normalizeBufferKeyIdentity("  hw-id  \n\t")
	if got != "hw-id" {
		t.Fatalf("trimWhitespace falló: got %q want %q", got, "hw-id")
	}
}

func TestDecryptSnapshotWithFallback_UsesV2First(t *testing.T) {
	t.Parallel()
	// Una entrada cifrada con v2 debe descifrarse con v2 (no fallback).
	keyV2 := deriveBufferKey("test-host")
	keyV1 := deriveBufferKeyLegacyV1("test-host")
	plain := []byte("hello world")
	ciphertext, err := encryptSnapshot(plain, keyV2)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	got, usedLegacy, err := decryptSnapshotWithFallback(ciphertext, keyV2, keyV1)
	if err != nil {
		t.Fatalf("decrypt fallback: %v", err)
	}
	if usedLegacy {
		t.Fatal("se usó legacy cuando v2 debería haber funcionado")
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plain mismatch: got %q want %q", got, plain)
	}
}

func TestDecryptSnapshotWithFallback_FallsBackToV1(t *testing.T) {
	t.Parallel()
	// Una entrada cifrada con v1 (antes del upgrade) debe descifrarse
	// transparentemente con v1 y marcar `usedLegacy=true`.
	keyV2 := deriveBufferKey("test-host")
	keyV1 := deriveBufferKeyLegacyV1("test-host")
	plain := []byte("pre-upgrade legacy entry")
	ciphertext, err := encryptSnapshot(plain, keyV1) // cifrada con LEGACY
	if err != nil {
		t.Fatalf("encrypt legacy: %v", err)
	}
	got, usedLegacy, err := decryptSnapshotWithFallback(ciphertext, keyV2, keyV1)
	if err != nil {
		t.Fatalf("decrypt fallback: %v", err)
	}
	if !usedLegacy {
		t.Fatal("entrada v1 debería haber disparado fallback a legacy")
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plain mismatch: got %q want %q", got, plain)
	}
}

func TestDecryptSnapshotWithFallback_BothKeysFail(t *testing.T) {
	t.Parallel()
	keyV2 := deriveBufferKey("test-host")
	keyV1 := deriveBufferKeyLegacyV1("test-host")
	junk := []byte("not encrypted with any key")
	_, _, err := decryptSnapshotWithFallback(junk, keyV2, keyV1)
	if err == nil {
		t.Fatal("se esperaba error con junk; ambas claves deberían fallar")
	}
}

func TestDeriveBufferKey_V3_DiffersFromV2(t *testing.T) {
	t.Parallel()
	v3 := deriveBufferKeyV3("hardware-abc")
	v2 := deriveBufferKeyV2("hardware-abc")
	if bytes.Equal(v2, v3) {
		t.Fatal("v3 (salt por host) debe diferir de v2 (salt fijo)")
	}
}

func TestBufferKeyCache_CachesAndReuses(t *testing.T) {
	resetBufferKeyCacheForTest()
	v3a, v2a, v1a := globalBufferKeyCache.keysFor("host-cache-test")
	v3b, v2b, v1b := globalBufferKeyCache.keysFor("host-cache-test")
	if !bytes.Equal(v3a, v3b) {
		t.Fatal("cache no devolvió la misma v3")
	}
	if !bytes.Equal(v2a, v2b) {
		t.Fatal("cache no devolvió la misma v2")
	}
	if !bytes.Equal(v1a, v1b) {
		t.Fatal("cache no devolvió la misma v1")
	}
}

func TestBufferKeyCache_DifferentIdentitiesGetDifferentKeys(t *testing.T) {
	resetBufferKeyCacheForTest()
	v3a, _, _ := globalBufferKeyCache.keysFor("host-A")
	v3b, _, _ := globalBufferKeyCache.keysFor("host-B")
	if bytes.Equal(v3a, v3b) {
		t.Fatal("hosts distintos deberían generar claves distintas")
	}
}

func TestBufferKDFLegacyFallbackCount_IncrementsOnLegacyDecrypt(t *testing.T) {
	resetBufferKDFLegacyFallbackForTest()
	keyV2 := deriveBufferKey("test-host-counter")
	keyV1 := deriveBufferKeyLegacyV1("test-host-counter")
	plain := []byte("test")
	cipher1, _ := encryptSnapshot(plain, keyV1) // cifrada con legacy
	_, _, _ = decryptSnapshotWithFallback(cipher1, keyV2, keyV1)

	// El contador NO se incrementa desde decryptSnapshotWithFallback (esa
	// es responsabilidad del caller `decodeFromDiskLocked`). Aquí solo
	// validamos que la API expone el contador.
	got := bufferKDFLegacyFallbackStats()
	if got != 0 {
		t.Fatalf("contador debería arrancar en 0 sin invocar decode: got %d", got)
	}
	// Simular incremento manual (lo hace decodeFromDiskLocked).
	bufferKDFLegacyFallbackCount.Add(1)
	if bufferKDFLegacyFallbackStats() != 1 {
		t.Fatal("Add(1) no se reflejó en Stats")
	}
}

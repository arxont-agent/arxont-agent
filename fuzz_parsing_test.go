// fuzz_parsing_test.go — Fuzz tests de los parsers que tocan entrada
// externa o disco (Bloque F #36).
//
// Por qué fuzz aquí
//
//	El agente parsea:
//	  1. JSON de respuestas del backend (`ingestAPIResult`,
//	     `registerHostResponse`, `refreshTokenResponse`). Inputs
//	     potencialmente arbitrarios si un middlebox altera la
//	     respuesta (proxy roto, SSL inspection con respuesta de
//	     error HTML).
//	  2. Magic byte + DEFLATE-compressed bytes del buffer en disco.
//	     Inputs potencialmente corruptos por ENOSPC, power-cut, FS
//	     remoto con write torn.
//	  3. Env files custom (`readEnvValueFromFile`). Inputs son
//	     archivos del FS que un operador puede haber editado a mano.
//
//	Cualquier panic en estos paths tira el agente. Fuzz detecta inputs
//	que provoquen panics, índices fuera de rango, OOM por allocation
//	desmedida, o decompression bombs.
//
// Cómo correr el fuzz manualmente
//
//	go test -fuzz=FuzzReadEnvValueFromFile -fuzztime=30s
//	go test -fuzz=FuzzDecompressFromDisk     -fuzztime=30s
//	go test -fuzz=FuzzIngestRequestIDFromJSON -fuzztime=30s
//
//	En CI: las semillas del corpus se ejecutan en cada `go test`; el
//	fuzz "completo" solo se corre en nightly o on-demand.
package main

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzReadEnvValueFromFile alimenta contenidos arbitrarios al parser
// de env files. El contrato es: NUNCA panic. Errores son aceptables
// (archivo malformado), pero el agente no debe caer.
func FuzzReadEnvValueFromFile(f *testing.F) {
	// Corpus de semillas: casos comunes y bordes.
	seeds := []string{
		"",
		"ARXONT_TOKEN=abc123",
		"ARXONT_TOKEN=\"quoted value\"",
		"ARXONT_TOKEN='single quoted'",
		"# comment line\nARXONT_TOKEN=def",
		"ARXONT_TOKEN=line1\nARXONT_TOKEN=line2", // duplicate
		"=no-key",
		"NO_VALUE=",
		"ARXONT_TOKEN==double-equals",
		"   ARXONT_TOKEN   =   spaced   ",
		"ARXONT_TOKEN=" + string([]byte{0x00, 0x01, 0x02}), // control bytes
	}
	for _, s := range seeds {
		f.Add(s, "ARXONT_TOKEN")
	}

	f.Fuzz(func(t *testing.T, content string, key string) {
		// Guardrails: limita el tamaño de input para no agotar disco
		// del fuzzer; > 1 MiB no aporta cobertura nueva al parser.
		if len(content) > 1<<20 || len(key) > 256 {
			t.Skip()
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "env")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		// Si esto panica, el fuzzer lo reporta.
		_, _ = readEnvValueFromFile(path, key)
	})
}

// FuzzDecompressFromDisk alimenta bytes arbitrarios al decoder del
// buffer (magic byte + frame v1/v2 + DEFLATE). El contrato es no
// panicar incluso ante corrupción brutal (power-cut, FS remoto, etc.).
func FuzzDecompressFromDisk(f *testing.F) {
	// Semillas: frame válido v2 + JSON crudo + bytes random.
	seeds := [][]byte{
		nil,
		{},
		[]byte("{}"),
		[]byte("{\"key\":\"value\"}"),
		{0x00},
		{0xFF},
		{0x1F, 0x8B},                   // gzip magic prefix (no es nuestro frame)
		{0x02, 0x00, 0x00, 0x00, 0x00}, // pseudo-v2 truncado
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip() // > 1 MiB no aporta cobertura
		}
		// decompressFromDisk no debe panicar nunca, sólo retornar error.
		_, _, _ = decompressFromDisk(data)
	})
}

// FuzzIngestRequestIDFromJSON alimenta bytes arbitrarios al extractor
// de UUID del buffer JSON. Contrato: no panic; devuelve "" en cualquier
// caso no parseable.
func FuzzIngestRequestIDFromJSON(f *testing.F) {
	seeds := [][]byte{
		nil,
		{},
		[]byte("{}"),
		[]byte(`{"uuid":"abc-123"}`),
		[]byte(`{"uuid":null}`),
		[]byte(`{"uuid":123}`),
		[]byte(`{"uuid":"` + string([]byte{0x00, 0xFF}) + `"}`),
		[]byte(`{`), // JSON truncado
		[]byte(`{"uuid":"` + string(make([]byte, 1024)) + `"}`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		_ = ingestRequestIDFromJSON(data)
	})
}

// FuzzNormalizeBaseURLToIngest alimenta strings arbitrarios a la
// normalización de URLs. Contrato: no panic. Inputs malformados deben
// retornar "" o la URL original sin alteración no segura.
func FuzzNormalizeBaseURLToIngest(f *testing.F) {
	seeds := []string{
		"",
		"https://api.arxont.com",
		"https://api.arxont.com/",
		"https://api.arxont.com/api/v1/agent/ingest",
		"http://localhost:8080/api/ingest",
		"://broken",
		"https://" + string(make([]byte, 1024)),
		"https://api.example.com?q=" + string([]byte{0x00, 0x01}),
		"javascript:alert(1)",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			t.Skip()
		}
		_ = normalizeBaseURLToIngest(raw)
	})
}

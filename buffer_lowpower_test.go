package main

import (
	"testing"
)

func TestLowPowerBufferReducido(t *testing.T) {
	opts := bufferOptions{maxKeys: lowPowerBufferKeys, maxBytes: int64(lowPowerBufferBytes)}
	if opts.effectiveMaxKeys() != 2000 {
		t.Fatalf("maxKeys=%d want 2000", opts.effectiveMaxKeys())
	}
	if opts.effectiveMaxBytes() != 32*1024*1024 {
		t.Fatalf("maxBytes=%d want 32MiB", opts.effectiveMaxBytes())
	}
}

// TestNormalModeBufferCompleto bloquea regresiones del dimensionamiento
// post-Bloque D (compresión-en-disco): 51 840 claves / 56 MiB = 3 días
// exactos de cobertura a 5 s/ciclo.
func TestNormalModeBufferCompleto(t *testing.T) {
	opts := bufferOptions{}
	if opts.effectiveMaxKeys() != 51840 {
		t.Fatalf("maxKeys=%d want 51840 (3 días × 86400s / 5s)", opts.effectiveMaxKeys())
	}
	if opts.effectiveMaxBytes() != 56*1024*1024 {
		t.Fatalf("maxBytes=%d want 56MiB", opts.effectiveMaxBytes())
	}
}

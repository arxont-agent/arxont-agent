package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestHashExecutableFile_cacheAndRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bin")
	payload := []byte("arxont-inventory-test")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	want := hex.EncodeToString(sum[:])

	got1 := HashExecutableFile(path)
	if got1 != want {
		t.Fatalf("hash1: got %q want %q", got1, want)
	}
	got2 := HashExecutableFile(path)
	if got2 != want {
		t.Fatalf("hash2 (cache): got %q want %q", got2, want)
	}
}

func TestHashExecutableFile_unknownOnMissing(t *testing.T) {
	if got := HashExecutableFile("/nonexistent/arxont-" + t.Name()); got != executableHashUnknown {
		t.Fatalf("got %q want %q", got, executableHashUnknown)
	}
}

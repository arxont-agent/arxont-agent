package main

import (
	"strings"
	"testing"
)

func TestInventory_StripNullBytesFromPath(t *testing.T) {
	t.Parallel()
	path, ok := sanitizeInventoryExecutablePath("/usr/bin/nginx\x00evil", "nginx", 42)
	if !ok {
		t.Fatal("expected sanitized path to be accepted")
	}
	if path != "/usr/bin/nginxevil" {
		t.Fatalf("got path %q", path)
	}
}

func TestInventory_EmptyPathAfterSanitizeIsDiscarded(t *testing.T) {
	t.Parallel()
	_, ok := sanitizeInventoryExecutablePath("\x00\x00", "orphan", 42)
	if ok {
		t.Fatal("path with only null bytes must be discarded")
	}
}

func TestSecurityInventory_DiscardsLongPaths(t *testing.T) {
	t.Parallel()
	longPath := "/" + strings.Repeat("a", maxInventoryExecutablePathLen)
	_, ok := sanitizeInventoryExecutablePath(longPath, "bigbin", 42)
	if ok {
		t.Fatal("path longer than 4096 chars must be discarded")
	}
}

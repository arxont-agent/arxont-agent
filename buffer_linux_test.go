//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDetectRemoteFilesystem(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mountsPath := filepath.Join(dir, "mounts")
	ext4Root := filepath.Join(dir, "root")
	nfsMount := filepath.Join(dir, "nfsmnt")
	content := strings.Join([]string{
		"/dev/sda1 " + ext4Root + " ext4 rw,relatime 0 0",
		"server:/export " + nfsMount + " nfs4 rw 0 0",
	}, "\n")
	if err := os.WriteFile(mountsPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	old := bufferProcMountsPath
	bufferProcMountsPath = mountsPath
	t.Cleanup(func() { bufferProcMountsPath = old })

	if !detectRemoteFilesystemFromMounts(filepath.Join(nfsMount, "buffer.db"), mountsPath) {
		t.Fatal("expected nfs4 path to be detected as remote/incompatible")
	}
	if detectRemoteFilesystemFromMounts(filepath.Join(ext4Root, "buffer.db"), mountsPath) {
		t.Fatal("expected ext4 path not to be flagged as remote")
	}
}

func TestCheckDiskSpacePositive(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "x.db")
	if n := checkDiskSpace(p); n <= 0 {
		t.Fatalf("checkDiskSpace want >0 on linux tmpfs/ext, got %d", n)
	}
}

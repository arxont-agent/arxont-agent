//go:build linux

package main

import (
	"path/filepath"

	"golang.org/x/sys/unix"
)

func checkDiskSpace(path string) int64 {
	dir := filepath.Dir(path)
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return -1
	}
	return int64(st.Bavail) * st.Bsize
}

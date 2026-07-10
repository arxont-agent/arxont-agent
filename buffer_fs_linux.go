//go:build linux

package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// bufferProcMountsPath permite tests con un fichero tipo /proc/mounts.
var bufferProcMountsPath = "/proc/mounts"

var incompatibleFSTypes = map[string]struct{}{
	"nfs":        {},
	"nfs4":       {},
	"cifs":       {},
	"smb":        {},
	"smb3":       {},
	"fuse.sshfs": {},
	"davfs":      {},
}

func detectRemoteFilesystem(path string) bool {
	return detectRemoteFilesystemFromMounts(path, bufferProcMountsPath)
}

func detectRemoteFilesystemFromMounts(path, mountsFile string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = filepath.Clean(path)
	} else {
		abs = filepath.Clean(abs)
	}
	if abs == "" {
		return false
	}

	f, err := os.Open(mountsFile)
	if err != nil {
		return false
	}
	defer f.Close()

	type row struct {
		mount  string
		fstype string
	}
	var rows []row

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		mnt := strings.ReplaceAll(fields[1], "\\040", " ")
		mnt = filepath.Clean(mnt)
		rows = append(rows, row{mount: mnt, fstype: fields[2]})
	}
	if err := sc.Err(); err != nil {
		return false
	}

	bestMount := ""
	bestFS := ""
	for _, m := range rows {
		if m.mount == "" {
			continue
		}
		var match bool
		if m.mount == "/" {
			match = strings.HasPrefix(abs, "/")
		} else {
			match = abs == m.mount || strings.HasPrefix(abs+string(filepath.Separator), m.mount+string(filepath.Separator))
		}
		if !match {
			continue
		}
		if len(m.mount) > len(bestMount) {
			bestMount = m.mount
			bestFS = m.fstype
		}
	}
	if bestMount == "" {
		return false
	}
	_, bad := incompatibleFSTypes[bestFS]
	return bad
}

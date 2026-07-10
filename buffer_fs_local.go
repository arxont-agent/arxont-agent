//go:build !linux && !windows

package main

// detectRemoteFilesystem en plataformas distintas de Linux/Windows no aplica heurística local.
func detectRemoteFilesystem(path string) bool {
	_ = path
	return false
}

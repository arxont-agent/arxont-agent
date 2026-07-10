package main

import (
	"os"
	"path/filepath"
	"sync"
)

var (
	cachedAgentExecutableSHA string
	agentExecutableSHAOnce   sync.Once
)

// agentExecutableSHA256 devuelve SHA256 del binario en ejecución (cacheado).
func agentExecutableSHA256() string {
	agentExecutableSHAOnce.Do(func() {
		exe, err := os.Executable()
		if err != nil {
			return
		}
		exe, err = filepath.EvalSymlinks(exe)
		if err != nil {
			return
		}
		hash, err := sha256HexFile(exe)
		if err != nil {
			return
		}
		cachedAgentExecutableSHA = hash
	})
	return cachedAgentExecutableSHA
}

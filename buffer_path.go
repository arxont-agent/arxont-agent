// buffer_path.go — resolución de ruta persistente del buffer con jerarquía de fallback.
//
// Por qué existe: el agente puede carecer de permisos en rutas administradas;
// nunca debe abortar el monitoreo por no poder abrir un fichero local.
package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

const (
	managedBufferDirLinux  = "/etc/arxont"
	managedBufferFileName  = "buffer.db"
	fallbackBufferFileName = "arxont_buffer.db"
	linuxTmpBufferPath     = "/tmp/arxont_buffer.db"
)

// defaultBufferDBPath es la ruta efectiva resuelta en init(); puede ser cadena vacía
// (solo memoria). main_runtime.go la pasa a newLocalBuffer.
var defaultBufferDBPath string

func init() {
	defaultBufferDBPath = resolveBufferPath()
}

// bufferPathCandidatesHook, si no es nil, sustituye la lista de candidatos (solo tests).
var bufferPathCandidatesHook func() []string

func resolveBufferPath() string {
	var candidates []string
	if bufferPathCandidatesHook != nil {
		candidates = bufferPathCandidatesHook()
	} else {
		candidates = bufferPathCandidatesOrdered()
	}
	for _, p := range candidates {
		if strings.TrimSpace(p) == "" {
			continue
		}
		target := substitutePathIfRemoteFS(p)
		if !canWrite(target) {
			continue
		}
		removeCanWriteProbeArtifact(target)
		return target
	}
	return ""
}

// substitutePathIfRemoteFS devuelve una ruta local si el candidato está en FS remoto
// incompatible con bbolt (lógica por SO en *_fs_*.go).
func substitutePathIfRemoteFS(candidate string) string {
	if detectRemoteFilesystem(candidate) {
		tmp := remoteFSFallbackBufferPath()
		bufferLogWarnOnceRemote.Do(func() {
			logWarn("buffer_remote_fs", "filesystem incompatible con bbolt; usando ruta temporal local", bufferLogFields(tmp, "bbolt", map[string]any{
				"candidate":     candidate,
				"buffer_detail": "fallback_tmpfs",
			}))
		})
		return tmp
	}
	return candidate
}

var bufferLogWarnOnceRemote sync.Once

func remoteFSFallbackBufferPath() string {
	switch runtime.GOOS {
	case "windows":
		td := strings.TrimSpace(os.Getenv("TEMP"))
		if td == "" {
			td = os.TempDir()
		}
		return filepath.Join(td, "arxont_buffer.db")
	default:
		return linuxTmpBufferPath
	}
}

func bufferPathCandidatesOrdered() []string {
	switch runtime.GOOS {
	case "windows":
		return bufferPathCandidatesWindows()
	case "linux", "darwin":
		return bufferPathCandidatesUnixLike()
	default:
		return []string{filepath.Join(".", fallbackBufferFileName)}
	}
}

func bufferPathCandidatesUnixLike() []string {
	home, _ := os.UserHomeDir()
	var out []string
	out = append(out, filepath.Join(managedBufferDirLinux, managedBufferFileName))
	if home != "" {
		out = append(out, filepath.Join(home, ".cache", "arxont", managedBufferFileName))
	}
	out = append(out, linuxTmpBufferPath)
	out = append(out, filepath.Join(".", fallbackBufferFileName))
	return out
}

func bufferPathCandidatesWindows() []string {
	pf := strings.TrimSpace(os.Getenv("ProgramW6432"))
	if pf == "" {
		pf = strings.TrimSpace(os.Getenv("ProgramFiles"))
	}
	local := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	td := strings.TrimSpace(os.Getenv("TEMP"))
	if td == "" {
		td = os.TempDir()
	}
	var out []string
	if pf != "" {
		out = append(out, filepath.Join(pf, "Arxont", managedBufferFileName))
	}
	if local != "" {
		out = append(out, filepath.Join(local, "Arxont", managedBufferFileName))
	}
	if td != "" {
		out = append(out, filepath.Join(td, "arxont_buffer.db"))
	}
	out = append(out, filepath.Join(".", fallbackBufferFileName))
	return out
}

// canWrite comprueba que se puede crear el directorio (0750) y escribir un byte de prueba en la ruta.
// Solo crea el directorio si no existe: no debe relajar permisos de rutas ya presentes pero no escribibles (p. ej. /etc/arxont con 0750 y proceso no root).
func canWrite(path string) bool {
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return false
			}
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return false
	}
	if _, err := f.Write([]byte{0}); err != nil {
		_ = f.Close()
		return false
	}
	_ = f.Close()
	return true
}

// removeCanWriteProbeArtifact elimina ficheros de 1 byte creados por canWrite
// que no son bases bbolt válidas y bloquearían openOrRecoverBolt.
func removeCanWriteProbeArtifact(path string) {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() != 1 {
		return
	}
	_ = os.Remove(path)
}

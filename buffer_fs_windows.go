//go:build windows

// buffer_fs_windows.go — Detección de filesystems remotos en Windows
// para evitar colocar el buffer bbolt en lugares incompatibles
// (Bloque F #12).
//
// Por qué importa
//
//	bbolt necesita garantías POSIX de file locking (`flock`) que NO
//	se respetan en sistemas de archivos de red. Si el buffer cae en
//	un SMB/CIFS share, en una unidad mapeada de red, o en una carpeta
//	sincronizada por OneDrive/Dropbox, los síntomas observados en
//	clientes son:
//	  - Corrupción silenciosa del archivo (entrega de snapshots
//	    truncados que el backend rechaza con 422).
//	  - Deadlocks del agente al abrir el bbolt con FCNTL_LOCK que el
//	    server SMB devuelve EINVAL o ENOTSUP.
//	  - Tras un drain parcial, el archivo se "des-sincroniza" entre
//	    cliente y server, perdiendo entradas.
//
//	El agente prefiere caer a `os.TempDir()` (local, garantías POSIX)
//	en lugar de arriesgar la integridad del buffer.
//
// Detección
//
//	1. Path UNC (`\\server\share\...`) → remoto, siempre.
//	2. `GetDriveType(volRoot)` → cubre:
//	     - DRIVE_REMOTE   → mapped network drive (Z: que apunta a SMB).
//	     - DRIVE_CDROM, DRIVE_REMOVABLE → no soportados (lectura/escritura
//	       impredecibles, mejor caer a local).
//	3. Override `ARXONT_BUFFER_FORCE_LOCAL=1` → asume todo remoto y
//	     fuerza fallback a temp (útil para diagnóstico en clientes con
//	     OneDrive sincronizando carpetas system).
package main

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// detectRemoteFilesystem devuelve true si el path está en un FS
// incompatible con bbolt. Cubre:
//   - UNC paths (\\server\share).
//   - Mapped network drives (Z: → SMB).
//   - Removable / CD-ROM drives.
//   - Override por env ARXONT_BUFFER_FORCE_LOCAL=1.
func detectRemoteFilesystem(path string) bool {
	if strings.TrimSpace(os.Getenv("ARXONT_BUFFER_FORCE_LOCAL")) == "1" {
		return true
	}
	p := strings.TrimSpace(path)
	if p == "" {
		return false
	}
	// 1. Path UNC: \\server\share o \\?\UNC\... → siempre remoto.
	if strings.HasPrefix(p, `\\`) {
		return true
	}
	// 2. Detectar tipo de unidad vía GetDriveType.
	vol := filepath.VolumeName(p)
	if vol == "" {
		return false
	}
	root := vol + `\`
	u16, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return false
	}
	switch windows.GetDriveType(u16) {
	case windows.DRIVE_REMOTE:
		return true
	case windows.DRIVE_CDROM, windows.DRIVE_REMOVABLE:
		// Removibles tampoco soportan locking POSIX consistente.
		return true
	default:
		return false
	}
}

func isWindowsSharingViolation(err error) bool {
	if err == nil {
		return false
	}
	if errno, ok := err.(windows.Errno); ok && errno == windows.ERROR_SHARING_VIOLATION {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "sharing violation")
}

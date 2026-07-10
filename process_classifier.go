package main

import "strings"

// ProcessKind clasifica un proceso por su origen estructural.
// La clasificación usa exe_path y nombre — no listas de nombres.
// Es la fuente de verdad para detección; reemplaza heurísticas
// por nombre en backend para procesos nuevos.
type ProcessKind string

const (
	ProcessKindKernelThread     ProcessKind = "kernel_thread"
	ProcessKindSystemDaemon     ProcessKind = "system_daemon"
	ProcessKindContainerRuntime ProcessKind = "container_runtime"
	ProcessKindUserProcess      ProcessKind = "user_process"
)

// systemDaemonPaths son prefijos de ruta que identifican daemons
// del sistema operativo en Linux. No usar para Windows/macOS —
// cada OS tiene su propia lógica en classifyProcessByOS.
var linuxSystemDaemonPaths = []string{
	"/usr/lib/systemd/",
	"/lib/systemd/",
	"/usr/sbin/",
	"/sbin/",
	"/usr/libexec/",
	// Paths adicionales observados en prod
	"/usr/lib/openssh/",         // sshd-session en algunas distros
	"/usr/lib/udisks2/",         // udisksd
	"/usr/lib/polkit-1/",        // polkitd
	"/usr/lib/accountsservice/", // accounts-daemon
	"/usr/lib/upower/",          // upowerd
	"/usr/lib/NetworkManager/",  // NetworkManager helpers
	"/usr/lib/snapd/",           // snapd en Ubuntu
}

var linuxContainerRuntimePaths = []string{
	"/usr/bin/containerd",
	"/usr/bin/dockerd",
	"/usr/bin/runc",
	"/usr/sbin/containerd",
	"/usr/local/bin/containerd",
	"/usr/bin/containerd-shim-runc-v2",
	"/usr/local/sbin/containerd",
}

// isKernelThreadByName aplica reglas 2-3 de ClassifyProcess (solo nombre, sin exe).
func isKernelThreadByName(name string) bool {
	return strings.HasPrefix(name, "kworker/") ||
		strings.HasPrefix(name, "ksoftirqd/") ||
		strings.HasPrefix(name, "migration/") ||
		strings.HasPrefix(name, "rcu_") ||
		(strings.HasPrefix(name, "[") && strings.HasSuffix(name, "]"))
}

// ClassifyProcess determina el ProcessKind de un proceso
// usando solo exe_path y nombre. No usa listas de nombres seguros.
//
// Reglas en orden de precedencia:
//  1. exe_path vacío → kernel_thread (ningún proceso de usuario
//     tiene exe vacío en Linux; en Windows/macOS tampoco)
//  2. Nombre con formato kworker/N:M-* → kernel_thread
//  3. Nombre entre [ ] → kernel_thread
//  4. exe_path ephemeral:pid:* (Capa 2 sin exe) → user_process
//  5. exe_path bajo rutas de container runtime → container_runtime
//  6. exe_path bajo rutas de sistema → system_daemon
//  7. Resto → user_process
func ClassifyProcess(name, exePath, osFamily string) ProcessKind {
	// Regla 1: sin exe = hilo del kernel (regla estructural universal)
	if exePath == "" {
		return ProcessKindKernelThread
	}

	// Reglas 2-3: nombre indica hilo del kernel
	if isKernelThreadByName(name) {
		return ProcessKindKernelThread
	}

	// Regla adicional: path ficticio de buffer efímero
	// En este caso el exe no fue resuelto — clasificar solo por nombre.
	// Si el nombre no indica kernel thread (reglas 2-3), asumir user_process
	// salvo que el nombre coincida con daemon conocido.
	if strings.HasPrefix(exePath, "ephemeral:pid:") {
		return ProcessKindUserProcess
	}

	switch osFamily {
	case "windows":
		return classifyWindows(exePath)
	case "darwin":
		return classifyDarwin(exePath)
	default: // linux
		return classifyLinux(exePath)
	}
}

func classifyLinux(exePath string) ProcessKind {
	for _, p := range linuxContainerRuntimePaths {
		if exePath == p || strings.HasPrefix(exePath, p+"-") {
			return ProcessKindContainerRuntime
		}
	}
	for _, p := range linuxSystemDaemonPaths {
		if strings.HasPrefix(exePath, p) {
			return ProcessKindSystemDaemon
		}
	}
	return ProcessKindUserProcess
}

func classifyWindows(exePath string) ProcessKind {
	lower := strings.ToLower(exePath)
	if strings.HasPrefix(lower, `c:\windows\system32\`) ||
		strings.HasPrefix(lower, `c:\windows\syswow64\`) ||
		strings.HasPrefix(lower, `c:\windows\winsxs\`) {
		return ProcessKindSystemDaemon
	}
	return ProcessKindUserProcess
}

func classifyDarwin(exePath string) ProcessKind {
	if strings.HasPrefix(exePath, "/usr/libexec/") ||
		strings.HasPrefix(exePath, "/System/Library/") ||
		strings.HasPrefix(exePath, "/usr/sbin/") {
		return ProcessKindSystemDaemon
	}
	return ProcessKindUserProcess
}

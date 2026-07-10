//go:build !linux

// package_whitelist_other.go — Stub para plataformas sin dpkg/rpm
// (Windows, macOS, *BSD). Devuelve un conjunto vacío para que el
// inventario estructural mantenga el comportamiento previo a la
// introducción del filtro.
package main

import "context"

// packageManagedPaths en plataformas no-Linux es un no-op silencioso.
// Cumple el requisito de degradación silenciosa: ningún error, ningún
// log; simplemente no hay paquetes que filtrar.
func packageManagedPaths(_ context.Context) map[string]struct{} {
	return map[string]struct{}{}
}

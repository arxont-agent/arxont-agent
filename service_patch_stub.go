//go:build !linux && !darwin

// service_patch_stub.go — Stub no-op para plataformas sin patch
// post-install. Windows está cubierto por `kardianos/service` con su
// integración nativa al Service Control Manager (SCM), que ya configura
// `auto-start`, recovery actions y log routing.
//
// En cualquier OS futuro (FreeBSD, OpenBSD, etc.) sin implementación
// específica, la instalación funciona pero sin watchdog/restart-on-fail
// finos. Levantar una excepción aquí rompería el binario en plataformas
// secundarias; preferimos un no-op explícito.
package main

func patchPlatformService() error { return nil }

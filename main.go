// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2024 ARXONT
//
// main.go
//
// Entrypoint del binario arxont-agent. Delega en runEntrypoint (main_runtime.go)
// donde vive la lógica de flags, ingesta Ley 1931 / SCI y ciclo de telemetría.
package main

func main() {
	runEntrypoint()
}

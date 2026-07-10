// generate.go
//
// Define la automatizacion de generacion de artefactos eBPF (ELF + bindings Go)
// a partir de cpu_tracker.c usando bpf2go.
// Dependencias clave: clang/llvm, bpf2go y vmlinux.h en este directorio.
package ebpf

// Este comando genera los artefactos Go + ELF desde cpu_tracker.c.
// Requiere vmlinux.h presente en este directorio antes de ejecutar.
//
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.16.0 -cc clang -cflags "-O2 -g -Wall -Werror" cpu_tracker cpu_tracker.c -- -I.

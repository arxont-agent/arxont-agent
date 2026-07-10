//go:build linux

// package_whitelist_linux.go — Implementación Linux del whitelist
// dpkg/rpm. Ver doc.go en `package_whitelist.go` para el diseño.
//
// La lectura de dpkg se hace directamente sobre `/var/lib/dpkg/info/*.list`
// (más rápido que invocar `dpkg-query` por paquete y sin dependencia
// de subproceso). La lectura de rpm requiere invocar el binario `rpm`
// porque el formato de `/var/lib/rpm` es un BerkeleyDB/sqlite no
// estable entre versiones de RPM.
package main

import (
	"bytes"
	"context"
	"os/exec"
	"time"
)

// dpkgInfoGlobDefault es la ubicación canónica de los manifiestos
// dpkg en sistemas Debian/Ubuntu. Indirecto para tests.
var dpkgInfoGlobDefault = "/var/lib/dpkg/info/*.list"

// rpmCommandDefault es el binario consultado para listar ficheros
// gestionados por RPM. Indirecto para tests (override → cat fixture).
var rpmCommandDefault = "rpm"

// rpmQueryArgs lista todos los ficheros instalados por todos los
// paquetes RPM (`-qla`). Equivalente operacional a
// `rpm -qa --queryformat '[%{FILENAMES}\n]'` mencionado en el spec,
// más simple y con la misma semántica.
var rpmQueryArgs = []string{"-qla"}

// rpmQueryTimeout acota el tiempo total de `rpm -qla`. En sistemas
// con muchos paquetes RPM la consulta puede tardar varios segundos;
// si supera el límite la lista queda parcial pero no bloquea el
// inventario.
const rpmQueryTimeout = 20 * time.Second

// packageManagedPaths implementa la API documentada en
// `package_whitelist.go` para Linux. Lee dpkg y rpm con degradación
// silenciosa cuando alguno (o ninguno) está disponible.
func packageManagedPaths(ctx context.Context) map[string]struct{} {
	out := make(map[string]struct{})
	readDpkgListsFrom(dpkgInfoGlobDefault, out)
	addRpmManagedPaths(ctx, out)
	return out
}

// addRpmManagedPaths consulta la base RPM si el binario está
// disponible. Si rpm no existe en el PATH (Debian/Ubuntu puro), la
// función retorna sin escribir.
func addRpmManagedPaths(ctx context.Context, out map[string]struct{}) {
	if out == nil {
		return
	}
	binary, err := exec.LookPath(rpmCommandDefault)
	if err != nil {
		return
	}
	queryCtx, cancel := context.WithTimeout(ctx, rpmQueryTimeout)
	defer cancel()
	cmd := exec.CommandContext(queryCtx, binary, rpmQueryArgs...)
	// rpm puede escribir warnings en stderr; los descartamos para no
	// contaminar logs ni decisiones de filtrado.
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	if err := cmd.Start(); err != nil {
		return
	}
	readPathLines(stdout, out)
	_ = cmd.Wait()
}

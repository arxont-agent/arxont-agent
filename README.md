# ARXONT Agent

Cliente de telemetría multiplataforma (Linux, Windows, macOS) para medición energética en el host — RAPL en Linux cuando el hardware lo expone, estimaciones TDP en otros entornos — e inventario de procesos para cumplimiento operativo (NIS2).

## Qué es este repositorio

Este repositorio contiene **el agente cliente** (`arxont-agent`): el componente que se instala en la infraestructura del cliente, recolecta métricas del sistema y las envía por HTTPS al backend ARXONT.

**Este repositorio contiene el agente cliente. La plataforma (cálculo de carbono, informes ISO 14064/NIS2, panel) es un servicio propietario de ARXONT — este agente es el componente que se instala en su infraestructura y envía telemetría al backend.**

El agente no calcula CO₂ ni genera informes de cumplimiento; envía telemetría cruda (CPU, RAM, disco, red, potencia/energía cuando está disponible, inventario de procesos) y el backend ARXONT realiza el procesamiento.

## Licencia

[GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).

## Requisitos

- Go **1.25+** (ver `go.mod`)
- Linux: `clang`/`llvm` y headers del kernel solo si regeneras objetos eBPF (`make ebpf-gen`)
- Backend ARXONT accesible por HTTPS y un token de ingesta (`ARXONT_TOKEN`)

## Build

Desde la raíz de este repositorio:

```bash
# Binario nativo (optimizado, salida en bin/arxont-agent)
make build

# Binario ARM64 (Linux)
make build-arm64

# Regenerar artefactos eBPF (Linux, requiere clang + bpf2go)
make ebpf-gen

# Tests
make test
```

Equivalente sin Makefile:

```bash
go build -ldflags="-s -w" -o bin/arxont-agent .
```

## Configuración mínima

Variables habituales (también en archivo env gestionado, p. ej. `/etc/arxont/env` en Linux):

| Variable | Descripción |
|----------|-------------|
| `ARXONT_TOKEN` | Token de ingesta (API key del host) |
| `ARXONT_API_URL` o `ARXONT_INGEST_URL` | URL base HTTPS del backend (p. ej. `https://arxont.com`) |
| `ARXONT_MODE` | `auditoria`, `telemetria` o `integracion_siem` |

```bash
export ARXONT_TOKEN="your-token"
export ARXONT_API_URL="https://arxont.com"
./bin/arxont-agent
```

Instalación como servicio del sistema:

```bash
sudo ./bin/arxont-agent --install
```

## Documentación

- Comentarios de paquete en [`doc.go`](./doc.go) y documentación generada con `go doc`.
- Variables de entorno, modos y flags: `./bin/arxont-agent --help` y `./bin/arxont-agent --diag`.
- Arquitectura del agente (buffer offline, autoupdate, modos de operación): descrita en comentarios del código fuente y en el `Makefile`.

## Soporte

Para la plataforma ARXONT (panel, informes, facturación): [https://arxont.com](https://arxont.com) · [contacto@arxont.com](mailto:contacto@arxont.com)

Issues y contribuciones: pestaña **Issues** de este repositorio.

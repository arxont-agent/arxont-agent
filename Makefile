# Makefile del agente ARXONT
#
# Las optimizaciones de build (-s -w) eliminan símbolos e información de depuración
# no necesaria en runtime. Esto reduce el tamaño del binario y la presión de
# memoria al cargarlo, alineándose con principios Green IT del proyecto.

BINARY_NAME := arxont-agent
CMD_PACKAGE := .
BUILD_DIR := bin
OUTPUT := $(BUILD_DIR)/$(BINARY_NAME)
ARXONT_AGENT_VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.AgentVersion=$(ARXONT_AGENT_VERSION)
TOOLS_BIN := $(CURDIR)/.tools/bin
BPF2GO := $(TOOLS_BIN)/bpf2go
BPF2GO_VERSION := v0.16.0
LOCAL_GOPATH := $(CURDIR)/.gopath
LOCAL_GOMODCACHE := $(LOCAL_GOPATH)/pkg/mod

DIST_DIR := ../dist

# Tooling de calidad. Pinneado para builds reproducibles. Si no está
# disponible en PATH, los targets `lint` y `release-check` instalan en
# .tools/bin con la toolchain Go local (evita usar binarios precompilados
# con una versión de Go incompatible con el go.mod del proyecto).
GOLANGCI_VERSION := v2.3.0
GOLANGCI_BIN := $(TOOLS_BIN)/golangci-lint
COVERAGE_OUT := $(BUILD_DIR)/coverage.out
COVERAGE_HTML := $(BUILD_DIR)/coverage.html
COVERAGE_MIN ?= 60

.PHONY: build build-arm64 dist-agents clean clean-cache run ebpf-gen size-report \
	test test-race lint lint-install cover cover-html cover-check fuzz-smoke release-check-backend release-check

# build: compila el binario nativo optimizado para menor huella de recursos.
build:
	mkdir -p $(BUILD_DIR)
	go build -ldflags="$(LDFLAGS)" -o "$(OUTPUT)" "$(CMD_PACKAGE)"

# build-arm64: prepara artefactos para ARM64 (ej. AWS Graviton, mejor ROI carbono).
build-arm64:
	mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o "$(OUTPUT)-arm64" "$(CMD_PACKAGE)"

# dist-agents: artefactos publicables en CDN (CGO desactivado; rutas ../dist/*).
#
# Reproducible builds (Bloque F #39):
#   -trimpath          elimina rutas absolutas del build host (GOPATH).
#   -buildvcs=false    no incrusta info git (commit hash, dirty flag).
#   -ldflags '-buildid=' (vía REPRO_LDFLAGS) elimina build ID aleatorio del linker.
#
# Verificación bit-a-bit: `scripts/verify-reproducible-build.sh`.
REPRO_LDFLAGS := $(LDFLAGS) -buildid=
dist-agents:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="$(REPRO_LDFLAGS)" -o "$(DIST_DIR)/arxont-agent-linux-amd64" "$(CMD_PACKAGE)"
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="$(REPRO_LDFLAGS)" -o "$(DIST_DIR)/arxont-agent-linux-arm64" "$(CMD_PACKAGE)"
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="$(REPRO_LDFLAGS)" -o "$(DIST_DIR)/arxont-agent-windows-amd64.exe" "$(CMD_PACKAGE)"
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="$(REPRO_LDFLAGS)" -o "$(DIST_DIR)/arxont-agent-darwin-amd64" "$(CMD_PACKAGE)"
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="$(REPRO_LDFLAGS)" -o "$(DIST_DIR)/arxont-agent-darwin-arm64" "$(CMD_PACKAGE)"

# run: ejecuta el agente con sudo para escenarios que requieren privilegios eBPF.
run: build
	sudo "$(OUTPUT)"

# clean: elimina artefactos para mantener un entorno de desarrollo limpio.
clean:
	rm -rf "$(BUILD_DIR)"

# clean-cache: elimina caché local usada por ebpf-gen (GOPATH/GOMODCACHE bajo .gopath y binarios en .tools).
# Requiere red la próxima vez que se ejecute `make ebpf-gen` para reinstalar bpf2go y dependencias.
clean-cache:
	rm -rf "$(LOCAL_GOPATH)" "$(CURDIR)/.tools"

# ebpf-gen: genera artefactos eBPF desde C usando bpf2go.
# Nota Green IT: automatizar evita ciclos manuales repetitivos y reduce retrabajo.
ebpf-gen:
	@mkdir -p "$(TOOLS_BIN)"
	@if [ ! -x "$(BPF2GO)" ]; then \
		echo "bpf2go no encontrado en herramientas locales. Instalando $(BPF2GO_VERSION)..."; \
		GOBIN="$(TOOLS_BIN)" GOPATH="$(LOCAL_GOPATH)" GOMODCACHE="$(LOCAL_GOMODCACHE)" GOTOOLCHAIN=local go install github.com/cilium/ebpf/cmd/bpf2go@$(BPF2GO_VERSION); \
	fi
	PATH="$(TOOLS_BIN):$$PATH" GOPATH="$(LOCAL_GOPATH)" GOMODCACHE="$(LOCAL_GOMODCACHE)" GOTOOLCHAIN=local go generate ./internal/ebpf

# ---------------------------------------------------------------------------
# Calidad: lint, race, cobertura, release-check.
# ---------------------------------------------------------------------------

# test: unit tests + e2e in-process. NO incluye -race (más rápido para PRs).
test:
	go test -count=1 -timeout 5m ./...

# test-race: detecta data races (CI nightly + pre-release). Más lento (~2x).
test-race:
	go test -count=1 -race -timeout 10m ./...

# lint-install: compila golangci-lint desde fuentes usando la toolchain Go
# del proyecto. Esto garantiza que el linter procese código `go 1.25+` sin
# panics (las releases binarias oficiales se compilan con Go 1.24).
lint-install:
	@mkdir -p $(TOOLS_BIN)
	@if [ ! -x "$(GOLANGCI_BIN)" ]; then \
		echo "Instalando golangci-lint $(GOLANGCI_VERSION) desde fuentes..."; \
		GOBIN="$(TOOLS_BIN)" GOPATH="$(LOCAL_GOPATH)" GOMODCACHE="$(LOCAL_GOMODCACHE)" GOTOOLCHAIN=local \
			go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_VERSION); \
	fi

# lint: linter estático con configuración en .golangci.yml (raíz del repo).
lint: lint-install
	$(GOLANGCI_BIN) run --config=$(CURDIR)/.golangci.yml --timeout=5m ./...

# cover: tests con cobertura del paquete agent en archivo plano.
cover:
	@mkdir -p $(BUILD_DIR)
	go test -count=1 -coverprofile=$(COVERAGE_OUT) -timeout 5m ./...
	@go tool cover -func=$(COVERAGE_OUT) | tail -1

# cover-html: reporte HTML para inspección visual de líneas no cubiertas.
cover-html: cover
	go tool cover -html=$(COVERAGE_OUT) -o $(COVERAGE_HTML)
	@echo "Reporte HTML: $(COVERAGE_HTML)"

# cover-check: falla si la cobertura del paquete está por debajo de COVERAGE_MIN.
# Útil en CI: `make cover-check COVERAGE_MIN=65` evita regresiones.
cover-check: cover
	@total=$$(go tool cover -func=$(COVERAGE_OUT) | tail -1 | awk '{print $$3}' | sed 's/%//'); \
	awk -v cov="$$total" -v min="$(COVERAGE_MIN)" 'BEGIN { \
		if (cov+0 < min+0) { printf "FAIL: cobertura %s%% < umbral %s%%\n", cov, min; exit 1 } \
		else { printf "OK: cobertura %s%% >= umbral %s%%\n", cov, min } \
	}'

# fuzz-smoke (T6): ejecuta fuzz breve sobre parsers críticos del agente.
# Semillas del corpus corren en `go test`; aquí se añade mutación acotada.
FUZZ_TIME ?= 15s

fuzz-smoke:
	go test -count=1 -timeout 10m -fuzz=FuzzReadEnvValueFromFile -fuzztime=$(FUZZ_TIME) .
	go test -count=1 -timeout 10m -fuzz=FuzzDecompressFromDisk -fuzztime=$(FUZZ_TIME) .
	go test -count=1 -timeout 10m -fuzz=FuzzIngestRequestIDFromJSON -fuzztime=$(FUZZ_TIME) .
	go test -count=1 -timeout 10m -fuzz=FuzzNormalizeBaseURLToIngest -fuzztime=$(FUZZ_TIME) .

# release-check-backend (T5): integration + smoke opcionales si DATABASE_URL está definida.
release-check-backend:
	@if [ -z "$(DATABASE_URL)" ]; then \
		echo "SKIP release-check-backend (DATABASE_URL unset)"; \
	else \
		echo "Running backend integration tests..."; \
		cd ../backend && go test -count=1 -tags=integration -timeout 15m ./...; \
		echo "Running smoke tests..."; \
		cd .. && $(MAKE) smoke-test DATABASE_URL="$(DATABASE_URL)"; \
	fi

# release-check: gate pre-release completo. Corre todos los gates de
# calidad antes de publicar un binario. Si alguno falla, NO se debe
# firmar ni subir el release.
#
# Pasos:
#   1. lint:        gosec, errcheck, staticcheck (catch programador)
#   2. test-race:   race detector (catch concurrencia)
#   3. cover-check: cobertura no cayó por debajo de COVERAGE_MIN
#   4. fuzz-smoke: fuzz acotado de parsers (T6)
#   5. dist-agents: build reproducible cross-arch (sin CGO)
#   6. release-check-backend: integration + smoke si DATABASE_URL (T5)
#
# Salida: si todos los pasos pasan, el operador tiene confianza para
# firmar artefactos con Ed25519 y publicar manifest de versión.
release-check: lint test-race cover-check fuzz-smoke dist-agents release-check-backend
	@echo "============================================================"
	@echo "  release-check OK"
	@echo "  Listo para firmar artefactos en $(DIST_DIR) y publicar."
	@echo "============================================================"

# Reporte de tamaño para auditoría de Green IT
size-report:
	@echo "--- Reporte de Eficiencia de Binario ---"
	@go build -o bin/arxont-standard main.go
	@go build -ldflags="-s -w" -o bin/arxont-optimized main.go
	@ls -lh bin/arxont-standard bin/arxont-optimized
	@echo "Reducción aproximada:"
	@du -b bin/arxont-standard bin/arxont-optimized | awk '{last=$$1; getline; print (1 - $$1/last)*100 "% más ligero"}'

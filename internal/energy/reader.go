// reader.go
//
// Implementa la lectura de energia del host (RAPL) y fallback de TDP estatico
// para entornos sin interfaces powercap. Expone conversion robusta de energia
// acumulada a potencia en Watts para alimentar el calculo de carbono.
//
// Dominios RAPL: el contador de package (CPU) suele estar en el nodo raíz
// intel-rapl:0 o amd-rapl:0, o en un subdirectorio cuyo archivo name contiene "package".
// El dominio dram (RAM) aparece como subdirectorio con name "dram" en muchos
// Intel Xeon (Haswell+); en hardware consumer suele faltar y se degrada sin error.
// El descubrimiento de rutas ocurre una sola vez en NewReader (telemetría).
//
// Dependencias clave: /sys/class/powercap, /proc/cpuinfo y reloj monotono.
package energy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	intelRAPLBasePath = "/sys/class/powercap/intel-rapl:0"
	amdRAPLBasePath   = "/sys/class/powercap/amd-rapl:0"
)

var (
	readFile    = os.ReadFile
	statFile    = os.Stat
	readDir     = os.ReadDir
	now         = time.Now
	cpuInfoPath = "/proc/cpuinfo"
)

// Source describe el origen de la métrica de potencia.
type Source string

const (
	// SourceRAPL indica lectura física desde contadores RAPL.
	SourceRAPL Source = "rapl"
	// SourceStaticTDP indica estimación estática basada en modelo de CPU.
	SourceStaticTDP Source = "static-tdp"
)

// RAPLDomain identifica el dominio energético Intel RAPL a leer.
type RAPLDomain int

const (
	// RAPLDomainPackage es el dominio de paquete (energía CPU).
	RAPLDomainPackage RAPLDomain = iota
	// RAPLDomainDRAM es el dominio de memoria DRAM cuando el hardware lo expone.
	RAPLDomainDRAM
)

// Reading representa una lectura instantánea de energía acumulada.
type Reading struct {
	EnergyMicroJoules uint64
	Timestamp         time.Time
}

// Reader encapsula la estrategia de medición de potencia.
type Reader struct {
	source          Source
	raplPackagePath string
	raplDRAMPath    string // vacío si el hardware no expone dominio dram
	staticTDP       float64
}

// NewReader construye un lector según el modo operativo del agente.
//
// En modo telemetría intenta RAPL por ser más preciso para CRS. Si la fuente no
// está disponible, degrada a TDP estático para mantener continuidad operativa.
// En modo auditoría usa directamente TDP estático para minimizar dependencias.
func NewReader(mode string) (*Reader, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))

	switch mode {
	case "auditoria":
		tdp, err := getStaticTDP()
		if err != nil {
			return nil, fmt.Errorf("no se pudo resolver TDP estático: %w", err)
		}
		return &Reader{
			source:    SourceStaticTDP,
			staticTDP: tdp,
		}, nil
	case "telemetria":
		paths, err := discoverRAPLPaths()
		if err == nil && paths.packagePath != "" {
			if _, err := statFile(paths.packagePath); err == nil {
				return &Reader{
					source:          SourceRAPL,
					raplPackagePath: paths.packagePath,
					raplDRAMPath:    paths.dramPath,
				}, nil
			}
		}

		tdp, err := getStaticTDP()
		if err != nil {
			return nil, fmt.Errorf("rapl no disponible y fallback TDP falló: %w", err)
		}
		return &Reader{
			source:    SourceStaticTDP,
			staticTDP: tdp,
		}, nil
	default:
		return nil, fmt.Errorf("modo no soportado: %s", mode)
	}
}

// Source devuelve el origen de datos seleccionado para trazabilidad.
func (r *Reader) Source() Source {
	return r.source
}

// HasRAPLDomain indica si el lector puede leer el dominio solicitado.
func (r *Reader) HasRAPLDomain(domain RAPLDomain) bool {
	if r == nil || r.source != SourceRAPL {
		return false
	}
	switch domain {
	case RAPLDomainPackage:
		return r.raplPackagePath != ""
	case RAPLDomainDRAM:
		return r.raplDRAMPath != ""
	default:
		return false
	}
}

// StaticTDPWatts expone la estimación estática cuando aplica.
func (r *Reader) StaticTDPWatts() float64 {
	return r.staticTDP
}

// StaticOrResolvedTDP devuelve el TDP configurado en el lector cuando existe;
// si el lector es solo RAPL (staticTDP == 0), resuelve desde /proc/cpuinfo.
// Se usa al degradar lecturas RAPL no fiables (p. ej. delta 0 W) a estimación TDP
// sin duplicar lógica de descubrimiento en el colector.
func (r *Reader) StaticOrResolvedTDP() (float64, error) {
	if r.staticTDP > 0 {
		return r.staticTDP, nil
	}
	return getStaticTDP()
}

// NewRAPLReaderForPath construye un lector en modo RAPL contra la ruta indicada
// (p. ej. archivo energy_uj del dominio package). Pensado para pruebas;
// en producción use NewReader según el modo operativo.
func NewRAPLReaderForPath(energyUjPath string) *Reader {
	return &Reader{
		source:          SourceRAPL,
		raplPackagePath: energyUjPath,
	}
}

// NewRAPLReaderForPaths construye un lector RAPL con rutas package y dram opcional (pruebas).
func NewRAPLReaderForPaths(packageEnergyUjPath, dramEnergyUjPath string) *Reader {
	return &Reader{
		source:          SourceRAPL,
		raplPackagePath: packageEnergyUjPath,
		raplDRAMPath:    dramEnergyUjPath,
	}
}

// ReadEnergyReading captura energía acumulada del dominio package (CPU).
func (r *Reader) ReadEnergyReading() (Reading, error) {
	return r.ReadEnergyReadingForDomain(RAPLDomainPackage)
}

// ReadEnergyReadingForDomain captura una lectura de energía acumulada desde RAPL.
func (r *Reader) ReadEnergyReadingForDomain(domain RAPLDomain) (Reading, error) {
	if r.source != SourceRAPL {
		return Reading{}, errors.New("lectura de energía no aplica en modo static-tdp")
	}

	path, err := r.raplEnergyPathForDomain(domain)
	if err != nil {
		return Reading{}, err
	}

	data, err := readFile(path)
	if err != nil {
		return Reading{}, err
	}

	raw := strings.TrimSpace(string(data))
	value, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return Reading{}, fmt.Errorf("valor RAPL inválido %q: %w", raw, err)
	}

	return Reading{
		EnergyMicroJoules: value,
		Timestamp:         now(),
	}, nil
}

func (r *Reader) raplEnergyPathForDomain(domain RAPLDomain) (string, error) {
	switch domain {
	case RAPLDomainPackage:
		if r.raplPackagePath == "" {
			return "", errors.New("dominio RAPL package no configurado")
		}
		return r.raplPackagePath, nil
	case RAPLDomainDRAM:
		if r.raplDRAMPath == "" {
			return "", errors.New("dominio RAPL dram no disponible en este hardware")
		}
		return r.raplDRAMPath, nil
	default:
		return "", fmt.Errorf("dominio RAPL no soportado: %d", domain)
	}
}

type raplDiscoveredPaths struct {
	packagePath string
	dramPath    string
}

// discoverRAPLPaths resuelve rutas a energy_uj bajo intel-rapl:0 o amd-rapl:0.
// Limitación: sin dram en la mayoría de portátiles consumer.
func discoverRAPLPaths() (raplDiscoveredPaths, error) {
	for _, base := range []string{intelRAPLBasePath, amdRAPLBasePath} {
		paths, err := discoverRAPLPathsUnderBase(base)
		if err == nil && paths.packagePath != "" {
			return paths, nil
		}
	}
	return raplDiscoveredPaths{}, errors.New("no se encontró dominio RAPL package")
}

// discoverRAPLPathsUnderBase resuelve package y dram bajo un árbol powercap *-rapl:0.
func discoverRAPLPathsUnderBase(raplBasePath string) (raplDiscoveredPaths, error) {
	out := raplDiscoveredPaths{}

	rootEnergy := filepath.Join(raplBasePath, "energy_uj")
	if _, err := statFile(rootEnergy); err == nil {
		out.packagePath = rootEnergy
	}

	entries, err := readDir(raplBasePath)
	if err != nil {
		if out.packagePath != "" {
			return out, nil
		}
		return out, err
	}

	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		dir := filepath.Join(raplBasePath, ent.Name())
		nameBytes, err := readFile(filepath.Join(dir, "name"))
		if err != nil {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(string(nameBytes)))
		energyPath := filepath.Join(dir, "energy_uj")
		if _, err := statFile(energyPath); err != nil {
			continue
		}
		switch {
		case strings.Contains(name, "dram"):
			out.dramPath = energyPath
		case strings.Contains(name, "package"):
			out.packagePath = energyPath
		}
	}

	if out.packagePath == "" {
		return out, errors.New("no se encontró dominio RAPL package")
	}
	return out, nil
}

// ComputePowerWatts convierte dos lecturas de energía a potencia media en Watts.
//
// Fórmula: Power = DeltaEnergy / DeltaTime
// - DeltaEnergy se convierte de microjoules a joules.
// - DeltaTime se calcula en segundos.
func ComputePowerWatts(previous, current Reading) (float64, error) {
	if !current.Timestamp.After(previous.Timestamp) {
		return 0, errors.New("timestamp actual debe ser mayor al previo")
	}
	if current.EnergyMicroJoules < previous.EnergyMicroJoules {
		return 0, errors.New("contador de energía decreciente; posible overflow no manejado")
	}

	deltaEnergyMicroJoules := current.EnergyMicroJoules - previous.EnergyMicroJoules
	deltaEnergyJoules := float64(deltaEnergyMicroJoules) / 1_000_000.0
	deltaTimeSeconds := current.Timestamp.Sub(previous.Timestamp).Seconds()
	if deltaTimeSeconds <= 0 {
		return 0, errors.New("delta de tiempo inválido")
	}

	return deltaEnergyJoules / deltaTimeSeconds, nil
}

// getStaticTDP estima TDP según modelo de CPU extraído de /proc/cpuinfo.
//
// Este fallback mantiene operación en entornos sin RAPL. Aunque menos preciso,
// evita perder por completo la señal energética necesaria para cálculo de CRS.
func getStaticTDP() (float64, error) {
	data, err := readFile(cpuInfoPath)
	if err != nil {
		return 0, err
	}

	model := cpuModelName(string(data))
	if model == "" {
		return 0, errors.New("no se encontró model name en /proc/cpuinfo")
	}

	modelLower := strings.ToLower(model)
	switch {
	case strings.Contains(modelLower, "xeon"),
		strings.Contains(modelLower, "epyc"),
		strings.Contains(modelLower, "ryzen 7"),
		strings.Contains(modelLower, "ryzen 9"),
		strings.Contains(modelLower, "i7"),
		strings.Contains(modelLower, "i9"):
		return 65.0, nil
	case strings.Contains(modelLower, "atom"),
		strings.Contains(modelLower, "celeron"),
		strings.Contains(modelLower, "pentium"),
		strings.Contains(modelLower, "i3"),
		strings.Contains(modelLower, "u cpu"),
		strings.Contains(modelLower, "mobile"):
		return 15.0, nil
	default:
		return 35.0, nil
	}
}

func cpuModelName(cpuInfo string) string {
	for _, line := range strings.Split(cpuInfo, "\n") {
		if !strings.HasPrefix(line, "model name") {
			continue
		}

		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		return strings.TrimSpace(parts[1])
	}
	return ""
}

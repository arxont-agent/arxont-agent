// reader_test.go
//
// Pruebas unitarias de la capa de energia con mocks de sistema de archivos para
// garantizar aislamiento de hardware (RAPL y cpuinfo) y validar bordes
// matematicos del calculo de potencia.
package energy

import (
	"errors"
	"os"
	"testing"
	"time"
)

func TestGetStaticTDPUsesMockedCPUInfo(t *testing.T) {
	originalReadFile := readFile
	originalCPUInfoPath := cpuInfoPath
	t.Cleanup(func() {
		readFile = originalReadFile
		cpuInfoPath = originalCPUInfoPath
	})

	cpuInfoPath = "/mock/proc/cpuinfo"
	readFile = func(path string) ([]byte, error) {
		if path != "/mock/proc/cpuinfo" {
			t.Fatalf("path inesperado: %s", path)
		}
		return []byte("model name\t: Intel(R) Core(TM) i7-1185G7\n"), nil
	}

	tdp, err := getStaticTDP()
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if tdp != 65.0 {
		t.Fatalf("tdp esperado=65.0 obtenido=%v", tdp)
	}
}

func TestNewReaderTelemetryFallsBackToStaticTDPWhenNoRAPL(t *testing.T) {
	originalStatFile := statFile
	originalReadFile := readFile
	originalCPUInfoPath := cpuInfoPath
	t.Cleanup(func() {
		statFile = originalStatFile
		readFile = originalReadFile
		cpuInfoPath = originalCPUInfoPath
	})

	statFile = func(path string) (os.FileInfo, error) {
		return nil, os.ErrNotExist
	}
	cpuInfoPath = "/mock/proc/cpuinfo"
	readFile = func(path string) ([]byte, error) {
		if path != "/mock/proc/cpuinfo" {
			return nil, errors.New("path no esperado")
		}
		return []byte("model name\t: Intel(R) Core(TM) i3-10110U CPU\n"), nil
	}

	reader, err := NewReader("telemetria")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if reader.Source() != SourceStaticTDP {
		t.Fatalf("fuente esperada=%s obtenida=%s", SourceStaticTDP, reader.Source())
	}
	if reader.StaticTDPWatts() != 15.0 {
		t.Fatalf("tdp esperado=15.0 obtenido=%v", reader.StaticTDPWatts())
	}
}

// TestStaticTDPGuestTelemetryPath documenta la ruta típica de VM sin RAPL de hardware.
// El agente emite tdp_static; el backend puede sustituir con allocated_from_parent
// cuando el host tiene parent_host_id vinculado (propagación fase 4, fuera de este paquete).
func TestStaticTDPGuestTelemetryPath(t *testing.T) {
	originalStatFile := statFile
	originalReadFile := readFile
	originalCPUInfoPath := cpuInfoPath
	t.Cleanup(func() {
		statFile = originalStatFile
		readFile = originalReadFile
		cpuInfoPath = originalCPUInfoPath
	})

	statFile = func(path string) (os.FileInfo, error) {
		return nil, os.ErrNotExist
	}
	cpuInfoPath = "/mock/proc/cpuinfo"
	readFile = func(path string) ([]byte, error) {
		return []byte("model name\t: Intel(R) Core(TM) i3-10110U CPU\n"), nil
	}

	reader, err := NewReader("telemetria")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if reader.Source() != SourceStaticTDP {
		t.Fatalf("fuente esperada=%s obtenida=%s", SourceStaticTDP, reader.Source())
	}
}

func TestReadEnergyReadingEdgeCases(t *testing.T) {
	t.Run("rapl empty file", func(t *testing.T) {
		originalReadFile := readFile
		t.Cleanup(func() {
			readFile = originalReadFile
		})

		readFile = func(path string) ([]byte, error) {
			return []byte(""), nil
		}

		reader := &Reader{source: SourceRAPL, raplPackagePath: "/mock/rapl"}
		_, err := reader.ReadEnergyReading()
		if err == nil {
			t.Fatal("se esperaba error por archivo RAPL vacío")
		}
	})

	t.Run("rapl incoherent value", func(t *testing.T) {
		originalReadFile := readFile
		t.Cleanup(func() {
			readFile = originalReadFile
		})

		readFile = func(path string) ([]byte, error) {
			return []byte("not-a-number"), nil
		}

		reader := &Reader{source: SourceRAPL, raplPackagePath: "/mock/rapl"}
		_, err := reader.ReadEnergyReading()
		if err == nil {
			t.Fatal("se esperaba error por valor RAPL incoherente")
		}
	})
}

func TestComputePowerWattsWithDifferentTimeDeltas(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)

	t.Run("small delta time", func(t *testing.T) {
		previous := Reading{EnergyMicroJoules: 1_000_000, Timestamp: base}
		current := Reading{EnergyMicroJoules: 2_000_000, Timestamp: base.Add(100 * time.Millisecond)}

		power, err := ComputePowerWatts(previous, current)
		if err != nil {
			t.Fatalf("error inesperado: %v", err)
		}
		if power != 10.0 {
			t.Fatalf("potencia esperada=10.0 obtenida=%v", power)
		}
	})

	t.Run("large delta time", func(t *testing.T) {
		previous := Reading{EnergyMicroJoules: 1_000_000, Timestamp: base}
		current := Reading{EnergyMicroJoules: 2_000_000, Timestamp: base.Add(10 * time.Second)}

		power, err := ComputePowerWatts(previous, current)
		if err != nil {
			t.Fatalf("error inesperado: %v", err)
		}
		if power != 0.1 {
			t.Fatalf("potencia esperada=0.1 obtenida=%v", power)
		}
	})
}

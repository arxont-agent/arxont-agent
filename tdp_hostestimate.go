package main

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/shirou/gopsutil/v3/cpu"
)

// tdpFromModelRE extrae el valor de TDP nominal del modelo CPU cuando el
// fabricante lo deja en la cadena (Intel Xeon, AMD EPYC). Sin uso desde
// las plataformas Windows/macOS hasta que se integre la lectura real (#26 / #27 del roadmap).
//
//nolint:unused // referenciado por nominalHostTDPWatts (también pendiente)
var tdpFromModelRE = regexp.MustCompile(`(?i)(\d+)\s*W\b`)

// nominalHostTDPWatts devuelve un TDP nominal conservador para estimar potencia
// cuando no hay medición de hardware (Windows/macOS). Se intenta extraer un valor
// explícito en el nombre del modelo (poco frecuente); si no, 65 W típico desktop.
//
//nolint:unused // pendiente de cablear en collector_windows.go / collector_darwin.go
func nominalHostTDPWatts() float64 {
	infos, err := cpu.Info()
	if err != nil || len(infos) == 0 {
		return 65
	}
	model := strings.TrimSpace(infos[0].ModelName)
	if m := tdpFromModelRE.FindStringSubmatch(model); len(m) == 2 {
		if v, err := strconv.Atoi(m[1]); err == nil && v >= 5 && v <= 512 {
			return float64(v)
		}
	}
	return 65
}

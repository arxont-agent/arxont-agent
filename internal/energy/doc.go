// Package energy centraliza la captura y estimación de consumo energético.
//
// La calidad de esta señal afecta directamente el Carbon Risk Score (CRS):
// errores en potencia (W) producen sesgos acumulados en emisiones estimadas.
// Por eso el paquete prioriza fuentes físicas (RAPL) y define fallback explícito
// para entornos donde RAPL no está disponible (por ejemplo, WSL2).
//
// Cuando RAPL devuelve intervalo válido pero potencia 0 (VM, contador estancado),
// el colector Linux puede resolver TDP vía StaticOrResolvedTDP para degradar a
// estimación estática sin duplicar la lectura de cpuinfo en el agente principal.
//
// Dominios RAPL: en telemetría se descubren una vez bajo intel-rapl:0 o amd-rapl:0 (package y,
// opcionalmente, dram en servidores Intel Xeon). Sin dominio dram el lector sigue
// operando solo con package, sin error fatal.
package energy

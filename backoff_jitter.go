// backoff_jitter.go
//
// Helpers de jitter para backoff exponencial. Centralizado aquí para
// que tanto registerHost (Bloque C #18) como futuros call sites
// (drain del buffer, heartbeat) puedan aplicar la misma política.
//
// Por qué jitter:
//
//	Si N agentes pierden conectividad simultáneamente (corte de
//	red en el sitio del cliente, restart del backend, mantenimiento)
//	y todos reintentan con el MISMO backoff exponencial determinístico
//	0.5→1→2→4→8s, producen "thundering herd": picos sincronizados
//	contra el backend que estresan el reproceso y propagan la
//	indisponibilidad.
//
//	Añadir jitter aleatorio ±25 % al delay calculado desfasa los
//	reintentos en el tiempo. Marc Brooker (AWS) demostró en
//	"Exponential Backoff And Jitter" que esto reduce el pico de
//	carga en 4-8× con apenas penalización en el progreso de cada
//	cliente individual.
//
// Implementación:
//
//	jittered = delay * (1 + (rand[-1..+1] * fraction))
//
//	Con fraction=0.25 → rango [0.75*delay, 1.25*delay].
//
// Determinismo en tests:
//
//	`mathRand` es var package-level reasignable para que los tests
//	puedan inyectar una fuente reproducible. En producción usa el
//	generador global de math/rand/v2 (seguro para concurrencia,
//	no criptográfico — no se requiere CSPRNG aquí).
package main

import (
	"math/rand/v2"
	"time"
)

// randFloat64 es indireccionable en tests para inyectar un valor
// determinista en lugar de la aleatoriedad del runtime. En producción
// devuelve un float64 en [0.0, 1.0).
var randFloat64 = rand.Float64

// applyBackoffJitter devuelve `base` perturbado por ±`fraction` (0..1).
// Si `fraction <= 0` devuelve `base` sin cambios (jitter desactivado).
// Si `base <= 0` devuelve `base` (no se ajusta tiempos negativos).
//
// El resultado nunca es menor que `base * (1 - fraction)`. Esto evita
// que un jitter agresivo colapse el delay a cero y haga que reintentos
// bombardeen al backend.
func applyBackoffJitter(base time.Duration, fraction float64) time.Duration {
	if base <= 0 || fraction <= 0 {
		return base
	}
	if fraction > 1 {
		fraction = 1
	}
	// randFloat64 ∈ [0, 1) → desplazado a [-1, +1)
	delta := (randFloat64()*2 - 1) * fraction
	jittered := time.Duration(float64(base) * (1 + delta))
	if jittered < 0 {
		return 0
	}
	return jittered
}

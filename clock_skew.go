// clock_skew.go — Detección de saltos del reloj wall-clock para
// diagnóstico de "huecos" en el panel del backend (Bloque F #19).
//
// Problema que cierra
//
//	El agente envía cada snapshot con `captured_at = time.Now().UTC()`.
//	Si el reloj wall del host salta hacia atrás o hacia adelante de
//	forma abrupta (NTP corrige offset grande, virtualización con
//	`hwclock` desincronizado, contenedor que migra de host, sysadmin
//	corre `date` manual), el backend recibe snapshots con
//	`captured_at` no monotónicos y se generan dos síntomas:
//	  1. Si el salto es hacia ATRÁS: el backend deduplica por
//	     `captured_at` y descarta snapshots como "duplicados", el panel
//	     muestra huecos.
//	  2. Si el salto es hacia ADELANTE: el panel muestra snapshots
//	     "del futuro" que rompen las visualizaciones temporales.
//
//	Hoy el agente NO detecta esto; el diagnóstico requiere que el
//	cliente reporte el síntoma y el operador correlacione `journalctl`
//	(ntp logs) con la ventana del hueco. Tedio operacional alto.
//
// Solución
//
//	Compara wall-clock (`time.Now()`) con un timer monótono interno en
//	cada ciclo. Si la diferencia entre dos ciclos consecutivos excede
//	`clockSkewThreshold` (5 min por default), loguea un warning
//	estructurado con `event=clock_skew_detected` que el operador puede
//	correlacionar con NTP / virtualización.
//
//	El logging es **ONE-shot por salto**: un único log al detectar; no
//	se vuelve a loguear hasta que el reloj se estabilice (3 ciclos sin
//	saltos > threshold) y vuelva a saltar.
//
// Por qué no usar `monotonic clock` para captured_at
//
//	Wall-clock es OBLIGATORIO en `captured_at` porque el backend lo
//	necesita para correlacionar con eventos de otras fuentes (logs,
//	alertas externas, métricas centrales) y para agregaciones
//	temporales (gráficas horarias/diarias). El monotónico solo sirve
//	intra-proceso. Este módulo solo USA el monotónico para detectar la
//	desincronización entre wall y monotónico — no lo expone como
//	timestamp.
package main

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	// clockSkewThreshold define el "salto sospechoso" del wall-clock
	// respecto al monótono. 5 min es conservador:
	//   - NTP normalmente corrige offsets < 128 ms con slew (suave).
	//   - Saltos > 5 min indican: setear date manual, ntpdate -s
	//     agresivo, migración de VM con reloj congelado, contenedor
	//     que arranca con hwclock no inicializado.
	clockSkewThreshold = 5 * time.Minute

	// clockSkewStableCycles indica cuántos ciclos consecutivos sin
	// salto > threshold son necesarios para "olvidar" el warning
	// previo y permitir un nuevo log si el reloj vuelve a saltar.
	// Evita spam si el reloj oscila justo en el borde del threshold.
	clockSkewStableCycles = 3
)

// clockSkewDetector mantiene el estado para detectar saltos del wall-clock
// respecto al monótono entre llamadas sucesivas a `Tick()`.
//
// Truco clave en Go
//
//	`time.Now()` devuelve un `time.Time` con AMBAS lecturas (wall +
//	monotonic). Las operaciones aritméticas (`Sub`, `Before`, etc.)
//	prefieren el monotonic si está presente, por lo que un `t2.Sub(t1)`
//	es inmune al salto del wall-clock.
//
//	Para detectar el salto, leemos por separado:
//	  - wall:    `time.Now().Round(0)` (descarta el monotonic embebido).
//	  - monotonic: el delta del reading con monotonic preservado.
//
//	Si `wall_elapsed != mono_elapsed`, alguien tocó el reloj.
//
// Thread-safe. Diseñado para invocarse una vez por ciclo
// (`runCollectionCycle`), no es hot path.
//
// Testabilidad
//
//	En lugar de `time.Now()` inyectable (que arrastra problemas con la
//	preservación del monotonic clock en mocks), el detector usa
//	`clocksFn` que retorna `(wall, monoElapsedSinceStart)` por
//	separado. Tests pueden controlar cada eje independientemente.
type clockSkewDetector struct {
	mu                 sync.Mutex
	lastWall           time.Time     // wall puro absoluto
	lastMonoElapsed    time.Duration // monotonic acumulado desde "monoStart"
	stableCyclesPassed int
	warnedThisJump     bool

	// Contadores expuestos para `health.json` / Prometheus futuro.
	totalSkewsDetected atomic.Int64

	// clocksFn permite inyectar relojes falsos en tests. En producción
	// es `realClocks` (wraps time.Now()).
	clocksFn func() (wall time.Time, monoElapsedSinceStart time.Duration)
}

// globalClockSkewDetector es la instancia compartida del proceso.
var globalClockSkewDetector = &clockSkewDetector{clocksFn: realClocks}

// monoStart es la referencia inicial del monotonic clock (instante en
// que el binario cargó). Lo usamos para calcular elapsed sin arrastrar
// la complejidad del monotonic embebido en mocks.
var monoStart = time.Now()

// realClocks lee wall puro y elapsed monotonic real para producción.
func realClocks() (time.Time, time.Duration) {
	return time.Now().Round(0), time.Since(monoStart)
}

// Tick registra el momento actual y devuelve (delta, jumped). `delta`
// es la diferencia (wall_elapsed − mono_elapsed) entre Tick consecutivos.
// Idealmente ~0; si excede `clockSkewThreshold` se considera salto.
//
// Si `jumped == true`, el caller (`runCollectionCycle`) debe loguear el
// warning estructurado con `delta` para que el operador correlacione
// con NTP/virtualización.
//
// La primera llamada SIEMPRE devuelve `jumped=false` (no hay referencia
// previa); a partir de la segunda funciona normal.
func (d *clockSkewDetector) Tick() (delta time.Duration, jumped bool) {
	wallNow, monoElapsedNow := d.clocksFn()

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.lastWall.IsZero() {
		d.lastWall = wallNow
		d.lastMonoElapsed = monoElapsedNow
		return 0, false
	}

	wallElapsed := wallNow.Sub(d.lastWall)
	monoElapsed := monoElapsedNow - d.lastMonoElapsed
	delta = wallElapsed - monoElapsed

	d.lastWall = wallNow
	d.lastMonoElapsed = monoElapsedNow

	// `delta` negativa = wall saltó atrás; positiva = saltó adelante.
	// Comparamos el valor absoluto contra el threshold.
	if abs(delta) > clockSkewThreshold {
		if !d.warnedThisJump {
			d.warnedThisJump = true
			d.totalSkewsDetected.Add(1)
			d.stableCyclesPassed = 0
			return delta, true
		}
		d.stableCyclesPassed = 0
		return delta, false
	}

	// Reloj estable. Si hubo warning previo, contar ciclos estables.
	if d.warnedThisJump {
		d.stableCyclesPassed++
		if d.stableCyclesPassed >= clockSkewStableCycles {
			d.warnedThisJump = false
			d.stableCyclesPassed = 0
		}
	}
	return delta, false
}

// Stats devuelve el total acumulado de saltos detectados desde el arranque.
func (d *clockSkewDetector) Stats() int64 {
	return d.totalSkewsDetected.Load()
}

// resetForTest borra el estado interno. Sólo tests.
func (d *clockSkewDetector) resetForTest() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastWall = time.Time{}
	d.lastMonoElapsed = 0
	d.stableCyclesPassed = 0
	d.warnedThisJump = false
	d.totalSkewsDetected.Store(0)
}

func abs(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

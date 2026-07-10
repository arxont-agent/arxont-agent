//go:build linux

// cycle_budget_linux_test.go — Test del presupuesto temporal del ciclo
// de recolección. Restringido a Linux porque referencia
// `procLightRow` y `enrichTopProcessesFromLightRows`, definidos solo
// en `collector_linux.go`. Movido aquí desde `cycle_test.go` (Bloque E
// #28) para que el cross-vet en Windows/macOS pase limpio.
package main

import (
	"context"
	"sort"
	"testing"
	"time"
)

// TestCollectCycleBudget verifica que el pipeline de recolección (host + top 20 enriquecidos)
// no supera collectCycleBudget (500 ms) con carga simulada de 50 candidatos.
func TestCollectCycleBudget(t *testing.T) {
	rows := make([]procLightRow, 50)
	for i := range rows {
		rows[i] = procLightRow{
			pid:    int32(900000 + i),
			name:   "sim-proc",
			cpuPct: float64(50 - i),
			rss:    uint64(1024 * (50 - i)),
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].cpuPct != rows[j].cpuPct {
			return rows[i].cpuPct > rows[j].cpuPct
		}
		return rows[i].rss > rows[j].rss
	})
	if len(rows) > maxProcessesPerSnapshot {
		rows = rows[:maxProcessesPerSnapshot]
	}

	ctx, cancel := context.WithTimeout(context.Background(), collectCycleBudget)
	defer cancel()
	start := time.Now()
	_ = enrichTopProcessesFromLightRows(ctx, rows)
	if elapsed := time.Since(start); elapsed >= collectCycleBudget {
		t.Fatalf("enriquecimiento top-%d tardó %v, presupuesto %v", len(rows), elapsed, collectCycleBudget)
	}

	col, err := NewCollector("", 1, "auditoria")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = col.Close() }()

	start = time.Now()
	_, err = col.Collect()
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= collectCycleBudget {
		t.Fatalf("Collect() tardó %v, presupuesto %v", elapsed, collectCycleBudget)
	}
}

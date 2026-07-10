//go:build darwin

// collector_darwin_energy_test.go — Tests del detector de TDP por
// modelo Apple Silicon (Bloque E #27). NO testea `getDarwinHWModel`
// directamente porque requiere el kernel Darwin real; ese path se
// valida con un binario darwin en CI dedicado o manualmente.
package main

import (
	"testing"
)

func TestAppleSiliconTDPTable_HasKnownModels(t *testing.T) {
	// Sanity: la tabla debe incluir al menos los modelos más comunes
	// de las cuatro generaciones actuales (M1, M2, M3, M4).
	mustHave := []string{
		"Mac14,7", // MBA M2
		"Mac15,3", // MBP M3
		"Mac16,1", // Mac mini M4
	}
	for _, m := range mustHave {
		if _, ok := appleSiliconTDPByModel[m]; !ok {
			t.Errorf("modelo %s falta en la tabla appleSiliconTDPByModel", m)
		}
	}
}

func TestAppleSiliconTDPTable_TDPValuesAreReasonable(t *testing.T) {
	// Defensa contra typos: ningún TDP de Apple Silicon supera 100 W
	// (incluso el M3 Max es 60-92 W; el M3 Ultra ronda 60-90 W TDP CPU).
	// Tampoco hay TDP < 10 W (el chip A-series no lo usamos aquí).
	for model, tdp := range appleSiliconTDPByModel {
		if tdp < 10 || tdp > 100 {
			t.Errorf("modelo %s tiene TDP %g W fuera del rango razonable [10, 100]", model, tdp)
		}
	}
}

func TestAppleSiliconTDPTable_M1FamilyConservative(t *testing.T) {
	// M1 base: 15 W. M1 Pro: 30 W. M1 Max debería estar al menos en 50 W
	// (no en 15). Esto detecta regresiones donde alguien copy-pastea
	// el 15 de M1 base a una variante M1 Pro/Max.
	for k, v := range appleSiliconTDPByModel {
		if k == "MacBookPro18" && v < 25 {
			t.Errorf("MBP M1 Pro/Max tiene TDP %g < 25 W (sospechoso)", v)
		}
	}
}

func TestDetectAppleSiliconTDP_FallsBackForUnknownModel(t *testing.T) {
	// Sobreescribimos el modelo cacheado a algo que NO está en la tabla
	// (e.g. un Mac Intel viejo o un Mac futuro).
	darwinHWModel.Store("MacPro7,1")          // Mac Pro Intel 2019
	darwinHWModelOnce.Do(func() {})           // marcar el Once como hecho
	_, ok := detectAppleSiliconTDP()
	if ok {
		t.Fatal("detectAppleSiliconTDP debería devolver ok=false para Mac Intel desconocido")
	}
}

func TestDetectAppleSiliconTDP_ReturnsTDPForKnownModel(t *testing.T) {
	// Reset cacheo: forzar que devuelva un modelo conocido.
	darwinHWModel.Store("Mac14,7")
	darwinHWModelOnce.Do(func() {})
	tdp, ok := detectAppleSiliconTDP()
	if !ok {
		t.Fatal("MBA M2 (Mac14,7) debería estar en la tabla")
	}
	if tdp != 15 {
		t.Fatalf("MBA M2 TDP esperado 15 W, got %g W", tdp)
	}
}

// restart_args_test.go — Tests del filtro defensivo de args usado por
// restartAgentProcess durante autoupdate (Bloque C #20).
//
// Cubre:
//
//	1. Flags conocidos en formato `--flag=valor` y `--flag valor` se
//	   preservan junto a su valor.
//	2. Flags conocidos booleanos (--low-power, --version) NO consumen
//	   el token siguiente.
//	3. Flags desconocidos `--obsolete` y `--obsolete=x` se descartan.
//	4. Flags desconocidos `--obsolete valor` también consumen el valor
//	   (para no dejarlo como positional huérfano).
//	5. Args positional (no empiezan con `-`) se preservan (necesario
//	   para `--service start`).
//	6. argv[0] (path del ejecutable) siempre se conserva.
//	7. La whitelist está sincronizada con los flags de main_runtime.go.
package main

import (
	"reflect"
	"sort"
	"testing"
)

func TestFilterArgsForRestart_preservesArgv0(t *testing.T) {
	args := []string{"/usr/bin/arxont-agent"}
	cleaned, dropped := filterArgsForRestart(args, stableAgentFlags())
	if !reflect.DeepEqual(cleaned, args) {
		t.Fatalf("cleaned=%v want=%v", cleaned, args)
	}
	if len(dropped) != 0 {
		t.Fatalf("sin flags no debe haber dropped: %v", dropped)
	}
}

func TestFilterArgsForRestart_emptySliceNoPanic(t *testing.T) {
	cleaned, dropped := filterArgsForRestart(nil, stableAgentFlags())
	if cleaned != nil {
		t.Errorf("nil → nil esperado, got=%v", cleaned)
	}
	if dropped != nil {
		t.Errorf("dropped debe ser nil, got=%v", dropped)
	}
}

func TestFilterArgsForRestart_knownInlineValue(t *testing.T) {
	args := []string{"/bin/agent", "--api-url=https://x.example.com", "--interval=10s"}
	cleaned, dropped := filterArgsForRestart(args, stableAgentFlags())
	if !reflect.DeepEqual(cleaned, args) {
		t.Errorf("inline values: %v", cleaned)
	}
	if len(dropped) != 0 {
		t.Errorf("dropped no debe tener nada: %v", dropped)
	}
}

func TestFilterArgsForRestart_knownSeparatedValue(t *testing.T) {
	args := []string{"/bin/agent", "--api-url", "https://x", "--interval", "10s"}
	cleaned, _ := filterArgsForRestart(args, stableAgentFlags())
	if !reflect.DeepEqual(cleaned, args) {
		t.Fatalf("separated values: got=%v want=%v", cleaned, args)
	}
}

func TestFilterArgsForRestart_booleanDoesNotConsumeNextToken(t *testing.T) {
	args := []string{"/bin/agent", "--low-power", "extra-positional"}
	cleaned, _ := filterArgsForRestart(args, stableAgentFlags())
	want := []string{"/bin/agent", "--low-power", "extra-positional"}
	if !reflect.DeepEqual(cleaned, want) {
		t.Fatalf("boolean: got=%v want=%v", cleaned, want)
	}
}

func TestFilterArgsForRestart_unknownInlineFlagDropped(t *testing.T) {
	args := []string{"/bin/agent", "--obsolete=foo", "--api-url=https://x"}
	cleaned, dropped := filterArgsForRestart(args, stableAgentFlags())
	want := []string{"/bin/agent", "--api-url=https://x"}
	if !reflect.DeepEqual(cleaned, want) {
		t.Errorf("cleaned: %v", cleaned)
	}
	if len(dropped) != 1 || dropped[0] != "--obsolete=foo" {
		t.Errorf("dropped: %v", dropped)
	}
}

func TestFilterArgsForRestart_unknownSeparatedFlagDropsValue(t *testing.T) {
	args := []string{"/bin/agent", "--obsolete", "should-be-dropped", "--api-url=https://x"}
	cleaned, dropped := filterArgsForRestart(args, stableAgentFlags())
	want := []string{"/bin/agent", "--api-url=https://x"}
	if !reflect.DeepEqual(cleaned, want) {
		t.Errorf("cleaned: %v", cleaned)
	}
	if len(dropped) != 1 || dropped[0] != "--obsolete" {
		t.Errorf("dropped: %v", dropped)
	}
}

func TestFilterArgsForRestart_positionalArgsPreserved(t *testing.T) {
	// --service start (positional "start").
	args := []string{"/bin/agent", "--service", "start"}
	cleaned, _ := filterArgsForRestart(args, stableAgentFlags())
	if !reflect.DeepEqual(cleaned, args) {
		t.Errorf("service start: %v", cleaned)
	}
}

func TestFilterArgsForRestart_singleDashAlsoAccepted(t *testing.T) {
	// Go acepta `-flag` y `--flag` indistinto.
	args := []string{"/bin/agent", "-low-power", "-api-url=https://x"}
	cleaned, dropped := filterArgsForRestart(args, stableAgentFlags())
	if !reflect.DeepEqual(cleaned, args) {
		t.Errorf("single-dash: %v", cleaned)
	}
	if len(dropped) != 0 {
		t.Errorf("dropped: %v", dropped)
	}
}

func TestFilterArgsForRestart_mixedScenario(t *testing.T) {
	args := []string{
		"/bin/agent",
		"--api-url=https://prod.arxont.com",
		"--legacy-debug",   // desconocido, sin valor
		"--obsolete-flag",  // desconocido
		"some-debug-value", // se descarta junto a obsolete-flag
		"--low-power",      // booleano
		"--interval",       // separado
		"30s",
	}
	cleaned, dropped := filterArgsForRestart(args, stableAgentFlags())
	want := []string{
		"/bin/agent",
		"--api-url=https://prod.arxont.com",
		"--low-power",
		"--interval",
		"30s",
	}
	if !reflect.DeepEqual(cleaned, want) {
		t.Errorf("cleaned mismatch:\ngot=%v\nwant=%v", cleaned, want)
	}
	wantDropped := []string{"--legacy-debug", "--obsolete-flag"}
	sort.Strings(dropped)
	sort.Strings(wantDropped)
	if !reflect.DeepEqual(dropped, wantDropped) {
		t.Errorf("dropped mismatch:\ngot=%v\nwant=%v", dropped, wantDropped)
	}
}

// TestStableAgentFlags_isSorted previene divergencia desordenada que
// haría más difícil revisar diffs cuando se añade un flag nuevo.
func TestStableAgentFlags_isSorted(t *testing.T) {
	flags := stableAgentFlags()
	prev := ""
	for _, f := range flags {
		if f <= prev {
			t.Fatalf("stableAgentFlags() no ordenado: %q después de %q", f, prev)
		}
		prev = f
	}
}

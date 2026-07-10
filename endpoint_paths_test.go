package main

import "testing"

// TestDetectEndpointMode verifica que el modo se infiere correctamente desde
// la URL de ingesta. Esta función es la base de toda la derivación de paths;
// un fallo aquí desencadenaría 404s del agente contra el backend correcto.
func TestDetectEndpointMode(t *testing.T) {
	cases := []struct {
		name string
		url  string
		want endpointMode
	}{
		{"legacy_root", "https://arxont.com/api/ingest", endpointModeLegacy},
		{"legacy_with_slash", "https://arxont.com/api/ingest/", endpointModeLegacy},
		{"legacy_reverse_proxy", "https://corp.example/svc/api/ingest", endpointModeLegacy},
		{"consolidated_root", "https://arxont.com/api/v1/agent/ingest", endpointModeConsolidated},
		{"consolidated_with_slash", "https://arxont.com/api/v1/agent/ingest/", endpointModeConsolidated},
		{"consolidated_reverse_proxy", "https://corp.example/svc/api/v1/agent/ingest", endpointModeConsolidated},
		{"unknown_defaults_to_legacy", "https://arxont.com/", endpointModeLegacy},
	}
	for _, tc := range cases {
		if got := detectEndpointMode(tc.url); got != tc.want {
			t.Errorf("[%s] got=%d want=%d", tc.name, got, tc.want)
		}
	}
}

// TestDerivedEndpoint_legacyMode confirma que un agente ya instalado
// (ARXONT_INGEST_URL=https://host/api/ingest) sigue apuntando a las rutas
// que el backend mantiene como legacy.
//
// Esta es la garantía de retrocompatibilidad: si este test falla, los hosts
// con la configuración antigua dejarán de enviar telemetría tras un upgrade
// del agente.
func TestDerivedEndpoint_legacyMode(t *testing.T) {
	in := "https://arxont.com/api/ingest"
	cases := map[string]struct {
		consolidatedPath string
		want             string
	}{
		"register":           {pathConsolidatedRegister, "https://arxont.com/api/v1/hosts/register"},
		"heartbeat":          {pathConsolidatedHeartbeat, "https://arxont.com/api/v1/agent/security-heartbeat"},
		"inventory":          {pathConsolidatedInventory, "https://arxont.com/api/v1/agent/security-inventory"},
		"refresh_token":      {pathConsolidatedRefreshToken, "https://arxont.com/api/v1/agent/refresh-token"},
		"version":            {pathConsolidatedVersion, "https://arxont.com/api/v1/agent/version"},
	}
	for name, tc := range cases {
		if got := derivedEndpoint(in, tc.consolidatedPath); got != tc.want {
			t.Errorf("[legacy/%s] got=%q want=%q", name, got, tc.want)
		}
	}
}

// TestDerivedEndpoint_consolidatedMode garantiza que cuando el operador
// configura una URL bajo /api/v1/agent/* (instalación moderna B2B), TODAS
// las llamadas del agente caen bajo el mismo prefijo y SecOps puede
// whitelistear con una sola regla.
func TestDerivedEndpoint_consolidatedMode(t *testing.T) {
	in := "https://arxont.com/api/v1/agent/ingest"
	cases := map[string]struct {
		consolidatedPath string
		want             string
	}{
		"register":      {pathConsolidatedRegister, "https://arxont.com/api/v1/agent/register"},
		"heartbeat":     {pathConsolidatedHeartbeat, "https://arxont.com/api/v1/agent/security-heartbeat"},
		"inventory":     {pathConsolidatedInventory, "https://arxont.com/api/v1/agent/security-inventory"},
		"refresh_token": {pathConsolidatedRefreshToken, "https://arxont.com/api/v1/agent/refresh-token"},
		"version":       {pathConsolidatedVersion, "https://arxont.com/api/v1/agent/version"},
	}
	for name, tc := range cases {
		if got := derivedEndpoint(in, tc.consolidatedPath); got != tc.want {
			t.Errorf("[consolidated/%s] got=%q want=%q", name, got, tc.want)
		}
	}
}

// TestNormalizeAPIBaseToIngest_defaultIsConsolidated valida la decisión de
// PR-1.4: cuando el operador solo pasa `--api-url https://host` SIN path,
// el agente usa el prefijo consolidado (/api/v1/agent/ingest). Es el
// recomendado para nuevas instalaciones B2B.
func TestNormalizeAPIBaseToIngest_defaultIsConsolidated(t *testing.T) {
	cases := map[string]string{
		"https://arxont.com":            "https://arxont.com/api/v1/agent/ingest",
		"https://arxont.com/":           "https://arxont.com/api/v1/agent/ingest",
		"https://corp.example/svc":      "https://corp.example/svc/api/v1/agent/ingest",
		"https://arxont.com/api/ingest": "https://arxont.com/api/ingest",                // legacy respetado
		"https://arxont.com/api/v1/agent/ingest": "https://arxont.com/api/v1/agent/ingest",
	}
	for in, want := range cases {
		if got := normalizeAPIBaseToIngest(in); got != want {
			t.Errorf("input=%q got=%q want=%q", in, got, want)
		}
	}
}

// TestNormalizeBaseURLToIngest_backwardCompat confirma que el wrapper
// histórico se delega a normalizeAPIBaseToIngest sin cambios visibles.
func TestNormalizeBaseURLToIngest_backwardCompat(t *testing.T) {
	if got := normalizeBaseURLToIngest("https://arxont.com"); got != "https://arxont.com/api/v1/agent/ingest" {
		t.Fatalf("wrapper roto: got=%q", got)
	}
	if got := normalizeBaseURLToIngest("https://arxont.com/api/ingest"); got != "https://arxont.com/api/ingest" {
		t.Fatalf("wrapper roto (legacy): got=%q", got)
	}
}

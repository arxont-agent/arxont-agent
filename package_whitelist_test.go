package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestFilterPackageManagedItems_ExactPathMatch verifica que el filtro
// elimina solo entradas cuya ruta coincida exactamente con una entrada
// del whitelist (Requisito #2 del prompt).
func TestFilterPackageManagedItems_ExactPathMatch(t *testing.T) {
	t.Parallel()
	items := []ProcessInventoryItem{
		{Name: "nginx", ExecutablePath: "/usr/sbin/nginx", ExecutableHash: "h1"},
		{Name: "myapp", ExecutablePath: "/opt/myapp/bin/myapp", ExecutableHash: "h2"},
	}
	wl := map[string]struct{}{
		"/usr/sbin/nginx": {},
	}
	out, filtered := filterPackageManagedItems(items, wl)
	if filtered != 1 {
		t.Fatalf("filtered=%d want 1", filtered)
	}
	if len(out) != 1 {
		t.Fatalf("len(out)=%d want 1", len(out))
	}
	if out[0].Name != "myapp" {
		t.Fatalf("retained=%q want myapp", out[0].Name)
	}
}

// TestFilterPackageManagedItems_NoMatch verifica que un binario en
// ruta no listada por el gestor sobrevive al filtro (Requisito #5:
// rutas anómalas siguen siendo anómalas porque NO coinciden con
// ninguna entrada del whitelist).
func TestFilterPackageManagedItems_NoMatch(t *testing.T) {
	t.Parallel()
	items := []ProcessInventoryItem{
		{Name: "nginx", ExecutablePath: "/tmp/nginx", ExecutableHash: "h1"},
	}
	wl := map[string]struct{}{
		"/usr/sbin/nginx": {}, // misma binaria, ruta legítima distinta
	}
	out, filtered := filterPackageManagedItems(items, wl)
	if filtered != 0 {
		t.Fatalf("filtered=%d want 0 (anomalous path must survive)", filtered)
	}
	if len(out) != 1 || out[0].ExecutablePath != "/tmp/nginx" {
		t.Fatalf("out=%+v want [{ExecutablePath:/tmp/nginx}]", out)
	}
}

// TestFilterPackageManagedItems_EmptyWhitelist ejercita la
// degradación silenciosa: sin entradas en el whitelist el filtro es
// no-op y devuelve el slice original sin reasignaciones inútiles.
func TestFilterPackageManagedItems_EmptyWhitelist(t *testing.T) {
	t.Parallel()
	items := []ProcessInventoryItem{
		{Name: "x", ExecutablePath: "/bin/x", ExecutableHash: "h"},
	}
	out, filtered := filterPackageManagedItems(items, nil)
	if filtered != 0 || len(out) != 1 {
		t.Fatalf("filtered=%d out=%v want 0/1", filtered, out)
	}
	out, filtered = filterPackageManagedItems(items, map[string]struct{}{})
	if filtered != 0 || len(out) != 1 {
		t.Fatalf("filtered=%d out=%v want 0/1 (empty map)", filtered, out)
	}
}

// TestFilterPackageManagedItems_EmptyItems valida que un inventario
// vacío no panea ni asigna memoria innecesaria.
func TestFilterPackageManagedItems_EmptyItems(t *testing.T) {
	t.Parallel()
	out, filtered := filterPackageManagedItems(nil, map[string]struct{}{"/x": {}})
	if filtered != 0 || len(out) != 0 {
		t.Fatalf("empty items must return 0/nil, got filtered=%d len=%d", filtered, len(out))
	}
}

// TestReadDpkgListsFrom_HappyPath simula un directorio dpkg con dos
// paquetes ficticios y comprueba que sus rutas se cargan en el set
// (cubre la detección dpkg "disponible").
func TestReadDpkgListsFrom_HappyPath(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	must := func(name, contents string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must("nginx.list", "/.\n/usr/sbin/nginx\n/etc/nginx/nginx.conf\n")
	must("openssh-server.list", "/usr/sbin/sshd\n/etc/ssh/sshd_config\n")
	// Fichero no-.list ignorado por el glob:
	must("ignored.txt", "/tmp/should-not-load\n")

	out := map[string]struct{}{}
	readDpkgListsFrom(filepath.Join(dir, "*.list"), out)

	wantExist := []string{
		"/usr/sbin/nginx", "/etc/nginx/nginx.conf",
		"/usr/sbin/sshd", "/etc/ssh/sshd_config",
	}
	for _, p := range wantExist {
		if _, ok := out[p]; !ok {
			t.Errorf("missing path %q in whitelist; got %v", p, keys(out))
		}
	}
	if _, ok := out["/."]; ok {
		t.Errorf("dpkg root sentinel '/.' must be skipped")
	}
	if _, ok := out["/tmp/should-not-load"]; ok {
		t.Errorf("non-.list files must be ignored")
	}
}

// TestReadDpkgListsFrom_NoFiles cubre el escenario "dpkg no
// disponible": el glob no casa con nada y la función debe retornar
// sin escribir (Requisito #4: degradación silenciosa).
func TestReadDpkgListsFrom_NoFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	out := map[string]struct{}{}
	readDpkgListsFrom(filepath.Join(dir, "*.list"), out)
	if len(out) != 0 {
		t.Fatalf("expected empty whitelist when dpkg dir empty, got %d", len(out))
	}
}

// TestReadPathLines_FiltersSpurious confirma que rutas relativas,
// líneas en blanco y el sentinel "/." de dpkg se descartan.
func TestReadPathLines_FiltersSpurious(t *testing.T) {
	t.Parallel()
	input := strings.NewReader(strings.Join([]string{
		"",
		"/.",
		"/usr/bin/foo",
		"   ",
		"relative/path/should/be/skipped",
		"  /usr/bin/bar  ",
	}, "\n"))
	out := map[string]struct{}{}
	readPathLines(input, out)
	want := []string{"/usr/bin/foo", "/usr/bin/bar"}
	if len(out) != len(want) {
		t.Fatalf("len=%d want %d (entries=%v)", len(out), len(want), keys(out))
	}
	for _, p := range want {
		if _, ok := out[p]; !ok {
			t.Errorf("missing %q", p)
		}
	}
}

// TestPackageManagedPathsFn_EmptyByDefault verifica que la
// indirección por variable funciona: el test sobreescribe el
// recolector para devolver un set conocido y `refreshPackageWhitelist`
// lo propaga.
func TestPackageManagedPathsFn_OverrideForTests(t *testing.T) {
	old := packageManagedPathsFn
	t.Cleanup(func() { packageManagedPathsFn = old })

	packageManagedPathsFn = func(_ context.Context) map[string]struct{} {
		return map[string]struct{}{"/usr/bin/expected": {}}
	}
	got := refreshPackageWhitelist(context.Background())
	if _, ok := got["/usr/bin/expected"]; !ok {
		t.Fatalf("override not honoured: %v", keys(got))
	}

	// Nil override: el wrapper debe devolver mapa vacío sin panear.
	packageManagedPathsFn = nil
	got = refreshPackageWhitelist(context.Background())
	if got == nil || len(got) != 0 {
		t.Fatalf("nil override must return empty map, got %v", got)
	}
}

// TestInventoryWhitelistIntegration ejercita el camino completo:
// con un whitelist inyectado, un proceso cuya ruta coincide debe NO
// aparecer en el payload enviado al backend, mientras que uno con
// ruta no listada sí aparece. Cubre el requisito #2 + #5 a nivel de
// integración del worker.
func TestInventoryWhitelistIntegration(t *testing.T) {
	old := packageManagedPathsFn
	t.Cleanup(func() { packageManagedPathsFn = old })

	tmp := t.TempDir()
	managed := filepath.Join(tmp, "managed-bin")
	anomalous := filepath.Join(tmp, "anomalous-bin")
	for _, p := range []string{managed, anomalous} {
		if err := os.WriteFile(p, []byte("fixture"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	_ = TakeEphemeralProcessesForInventory()
	now := time.Now().UTC()
	RecordEphemeralProcess(900001, "managed-worker", managed, now)
	RecordEphemeralProcess(900002, "anomalous-worker", anomalous, now)
	t.Cleanup(func() { _ = TakeEphemeralProcessesForInventory() })

	packageManagedPathsFn = func(_ context.Context) map[string]struct{} {
		return map[string]struct{}{managed: {}}
	}

	items := []ProcessInventoryItem{}
	for _, e := range TakeEphemeralProcessesForInventory() {
		items = mergeInventoryItem(items, ephemeralToInventoryItem(e))
	}
	wl := refreshPackageWhitelist(context.Background())
	out, filtered := filterPackageManagedItems(items, wl)

	if filtered != 1 {
		t.Fatalf("filtered=%d want 1 (managed-bin)", filtered)
	}
	for _, it := range out {
		if it.ExecutablePath == managed {
			t.Fatalf("managed-bin leaked into payload: %+v", it)
		}
	}
	foundAnomalous := false
	for _, it := range out {
		if it.ExecutablePath == anomalous {
			foundAnomalous = true
			break
		}
	}
	if !foundAnomalous {
		t.Fatalf("anomalous-bin missing from payload (whitelist must not affect anomalous paths): %+v", out)
	}
}

// keys auxiliar para imprimir claves de un set en mensajes de error.
func keys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

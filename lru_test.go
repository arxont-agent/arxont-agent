// lru_test.go — Tests del LRU bounded (Bloque D #24).
//
// Verifica: corrección funcional (set/get/update), política de eviction
// (LRU pura: el menos recientemente usado es el primero en salir),
// contadores (hits/misses/evictions), thread safety bajo concurrencia
// agresiva, y casos borde (maxSize 1, sobreescritura, set repetido del
// mismo valor).
package main

import (
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
)

func TestLRU_SetAndGet(t *testing.T) {
	t.Parallel()
	c := newLRUCache(3)
	c.Set("a", "1")
	c.Set("b", "2")
	c.Set("c", "3")
	if v, ok := c.Get("a"); !ok || v != "1" {
		t.Fatalf("Get(a) = (%q, %v) want (1, true)", v, ok)
	}
	if v, ok := c.Get("b"); !ok || v != "2" {
		t.Fatalf("Get(b) = (%q, %v) want (2, true)", v, ok)
	}
	if v, ok := c.Get("c"); !ok || v != "3" {
		t.Fatalf("Get(c) = (%q, %v) want (3, true)", v, ok)
	}
	if _, ok := c.Get("nope"); ok {
		t.Fatal("Get(nope) ok=true, want false")
	}
	if got := c.Len(); got != 3 {
		t.Fatalf("Len=%d want 3", got)
	}
}

func TestLRU_EvictionRemovesLeastRecentlyUsed(t *testing.T) {
	t.Parallel()
	c := newLRUCache(3)
	c.Set("a", "1") // tail
	c.Set("b", "2")
	c.Set("c", "3") // head
	c.Set("d", "4") // → eviction de "a" (tail)

	if _, ok := c.Get("a"); ok {
		t.Fatal("a debería haber sido evictada como LRU")
	}
	for _, k := range []string{"b", "c", "d"} {
		if _, ok := c.Get(k); !ok {
			t.Fatalf("%s debería seguir presente", k)
		}
	}
	if got := c.Len(); got != 3 {
		t.Fatalf("Len=%d want 3", got)
	}
	_, _, ev := c.Stats()
	if ev != 1 {
		t.Fatalf("evictions=%d want 1", ev)
	}
}

func TestLRU_GetPromotesEntry(t *testing.T) {
	t.Parallel()
	c := newLRUCache(3)
	c.Set("a", "1") // tail
	c.Set("b", "2")
	c.Set("c", "3") // head
	// Promoción: "a" pasa a head, "b" se queda como nuevo tail.
	c.Get("a")
	// Inserto "d", que debe evictar a "b" (nuevo tail), no a "a".
	c.Set("d", "4")
	if _, ok := c.Get("b"); ok {
		t.Fatal("b debería haber sido evictada (era la nueva tail tras promocionar a)")
	}
	if _, ok := c.Get("a"); !ok {
		t.Fatal("a debería seguir presente (fue promocionada antes del set)")
	}
}

func TestLRU_SetUpdatesExistingValueAndPromotes(t *testing.T) {
	t.Parallel()
	c := newLRUCache(2)
	c.Set("a", "1") // tail
	c.Set("b", "2") // head
	c.Set("a", "1-updated") // sobreescribe → ahora "a" es head, "b" es tail
	c.Set("c", "3")  // → eviction de "b"

	if v, ok := c.Get("a"); !ok || v != "1-updated" {
		t.Fatalf("Get(a) = (%q, %v) want (1-updated, true)", v, ok)
	}
	if _, ok := c.Get("b"); ok {
		t.Fatal("b debería haber sido evictada tras la sobreescritura de a")
	}
}

func TestLRU_StatsHitsAndMisses(t *testing.T) {
	t.Parallel()
	c := newLRUCache(2)
	c.Set("a", "1")
	c.Get("a")    // hit
	c.Get("a")    // hit
	c.Get("nope") // miss
	c.Get("none") // miss
	hits, misses, _ := c.Stats()
	if hits != 2 {
		t.Fatalf("hits=%d want 2", hits)
	}
	if misses != 2 {
		t.Fatalf("misses=%d want 2", misses)
	}
}

func TestLRU_MaxSizeOneEvictsOnEverySet(t *testing.T) {
	t.Parallel()
	c := newLRUCache(1)
	c.Set("a", "1")
	c.Set("b", "2") // evicta a
	c.Set("c", "3") // evicta b
	if _, ok := c.Get("a"); ok {
		t.Fatal("a debería haber sido evictada")
	}
	if _, ok := c.Get("b"); ok {
		t.Fatal("b debería haber sido evictada")
	}
	if v, ok := c.Get("c"); !ok || v != "3" {
		t.Fatalf("Get(c) = (%q, %v) want (3, true)", v, ok)
	}
	_, _, ev := c.Stats()
	if ev != 2 {
		t.Fatalf("evictions=%d want 2", ev)
	}
}

func TestLRU_ZeroOrNegativeMaxSizeIsNormalizedToOne(t *testing.T) {
	t.Parallel()
	for _, sz := range []int{0, -1, -100} {
		c := newLRUCache(sz)
		c.Set("a", "1")
		c.Set("b", "2") // forzaría eviction si maxSize=1
		if got := c.Len(); got > 1 {
			t.Fatalf("maxSize=%d → Len=%d, expected <=1 (normalizado a 1)", sz, got)
		}
	}
}

func TestLRU_ConcurrencyStress(t *testing.T) {
	const goroutines = 50
	const opsPerG = 1000
	c := newLRUCache(100)
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < opsPerG; i++ {
				k := fmt.Sprintf("k%d", (gid*opsPerG+i)%200) // 200 claves → forzar evictions
				if i%2 == 0 {
					c.Set(k, fmt.Sprintf("v%d", i))
				} else {
					_, _ = c.Get(k)
				}
			}
		}(g)
	}
	wg.Wait()
	if got := c.Len(); got > 100 {
		t.Fatalf("Len=%d want <=100 (tope respetado bajo concurrencia)", got)
	}
}

func TestLRU_HitPathHasNoExtraAlloc(t *testing.T) {
	c := newLRUCache(10)
	for i := 0; i < 10; i++ {
		c.Set(fmt.Sprintf("k%d", i), fmt.Sprintf("v%d", i))
	}
	allocs := testing.AllocsPerRun(1000, func() {
		_, _ = c.Get("k5")
	})
	// Tolerancia: 0 allocs en path de hit. Si el LRU empezara a copiar
	// strings o crear closures por iteración, esto saltaría.
	if allocs > 0 {
		t.Fatalf("hit path allocs=%v want 0 (regresión de rendimiento)", allocs)
	}
}

// TestExecutableHashCache_RespectsMaxEntries verifica que el cache
// global de seguridad respete la cota dura del Bloque D #24 incluso
// bajo presión de paths distintos (escenario: host long-uptime con
// compiladores que escupen ejecutables efímeros con paths únicos).
func TestExecutableHashCache_RespectsMaxEntries(t *testing.T) {
	resetExecutableHashCacheForTest()
	// Insertamos artificialmente 12 000 paths distintos directamente
	// en la LRU subyacente (sin tocar I/O de disco — usamos `Set`
	// con hash placeholder porque queremos validar la cota, no la
	// I/O).
	for i := 0; i < 12_000; i++ {
		executableHashCache.Set(fmt.Sprintf("/fake/bin/%d", i), executableHashUnknown)
	}
	if got := executableHashCache.Len(); got > executableHashCacheMaxEntries {
		t.Fatalf("Len=%d > maxEntries=%d (cota dura rota)", got, executableHashCacheMaxEntries)
	}
	_, _, ev := executableHashCacheStats()
	wantMin := int64(12_000 - executableHashCacheMaxEntries)
	if ev < wantMin {
		t.Fatalf("evictions=%d want >= %d", ev, wantMin)
	}
}

// TestExecutableHashCache_HitFromCache verifica que llamar dos veces
// HashExecutableFile sobre el mismo path solo abre el archivo una vez
// (cache hit el segundo). Usa un ejecutable real: el binario de prueba
// mismo (que sabemos existe).
func TestExecutableHashCache_HitFromCache(t *testing.T) {
	resetExecutableHashCacheForTest()
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("os.Executable no disponible: %v", err)
	}
	h1 := HashExecutableFile(exe)
	h2 := HashExecutableFile(exe)
	if h1 != h2 {
		t.Fatalf("hash 1 != hash 2 (%q vs %q)", h1, h2)
	}
	if h1 == executableHashUnknown {
		t.Fatalf("hash devolvió 'unknown' para el binario de test")
	}
	hits, _, _ := executableHashCacheStats()
	if hits == 0 {
		t.Fatalf("hits=0; el segundo HashExecutableFile debería haber pegado al cache")
	}
}

// TestExecutableHashCache_UnknownPathsAreNotIO verifica que paths
// sentinela ("", "[unknown]", "ephemeral:pid:*") devuelven 'unknown'
// sin tocar el cache ni el disco.
func TestExecutableHashCache_UnknownPathsAreNotIO(t *testing.T) {
	resetExecutableHashCacheForTest()
	for _, p := range []string{"", "  ", "[unknown]", "ephemeral:pid:1234"} {
		if got := HashExecutableFile(p); got != executableHashUnknown {
			t.Fatalf("HashExecutableFile(%q)=%q want %q", p, got, executableHashUnknown)
		}
	}
	hits, misses, _ := executableHashCacheStats()
	if hits != 0 || misses != 0 {
		t.Fatalf("paths sentinela no deberían tocar el cache (hits=%d, misses=%d)", hits, misses)
	}
}

// makeUniqueAtomicKey evita colisiones entre goroutines en el
// test concurrente.
//
//nolint:unused // helper documentado para futuros tests de concurrencia
func makeUniqueAtomicKey(counter *atomic.Int64) string {
	return fmt.Sprintf("k%d", counter.Add(1))
}

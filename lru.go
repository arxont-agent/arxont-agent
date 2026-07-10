// lru.go — Caché LRU genérico string→string con tope superior de entradas (Bloque D #24).
//
// Diseño
//
//	Doubly-linked list + map[string]*node clásico. La head apunta al
//	elemento más recientemente usado; la tail al menos usado. En `Get`
//	hit, el nodo se mueve al frente; en `Set` cuando se alcanza
//	`maxSize`, se desaloja la tail antes de insertar el nuevo nodo en
//	la head.
//
// Por qué in-tree y no `hashicorp/golang-lru/v2`
//
//	El proyecto sigue una política Green IT de minimizar dependencias
//	externas: cada paquete añadido sube la huella del binario y la
//	superficie de auditoría supply-chain. Esta implementación tiene
//	~80 LoC, cero allocs en el path de hit, y cubre el único uso real
//	(cache de hashes SHA256 de ejecutables, tope 10 000 entradas).
//
// Thread safety
//
//	Lock exclusivo en todas las operaciones. Trade-off consciente: LRU
//	pura requiere modificar el orden incluso en `Get` (promover el
//	nodo a head), por lo que usar `RWMutex` no ayudaría — toda lectura
//	necesitaría el upgrade del lock. Para el caso de uso real
//	(working set típico < 200 paths, mutaciones cada 10 minutos) la
//	contención es inexistente.
//
// Métricas
//
//	`Stats()` expone hits/misses/evictions con `atomic.Int64` para
//	consulta lock-free desde `health.json` (Bloque C #21) o futuras
//	métricas Prometheus (Bloque D #25, diferido).
package main

import (
	"sync"
	"sync/atomic"
)

// lruNode es un nodo de la lista doblemente enlazada interna.
type lruNode struct {
	key, value string
	prev, next *lruNode
}

// lruCache es una caché bounded string→string con política LRU pura.
// Thread-safe. Cero allocs en el path de hit (`Get` que acierta).
type lruCache struct {
	mu      sync.Mutex
	maxSize int
	items   map[string]*lruNode
	head    *lruNode // más reciente
	tail    *lruNode // menos reciente

	hits      atomic.Int64
	misses    atomic.Int64
	evictions atomic.Int64
}

// newLRUCache crea una caché con tope `maxSize`. Si `maxSize <= 0` se
// fija un default seguro (1) para evitar pánicos por programador
// (caller debería pasar siempre un valor positivo explícito).
func newLRUCache(maxSize int) *lruCache {
	if maxSize <= 0 {
		maxSize = 1
	}
	return &lruCache{
		maxSize: maxSize,
		items:   make(map[string]*lruNode, maxSize),
	}
}

// Get devuelve (value, true) si la entrada existe, promoviéndola al
// frente (más reciente). Devuelve ("", false) si no existe.
func (c *lruCache) Get(key string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.items[key]
	if !ok {
		c.misses.Add(1)
		return "", false
	}
	c.hits.Add(1)
	c.moveToFrontLocked(n)
	return n.value, true
}

// Set inserta o actualiza el par (key, value). Si la caché está llena
// y la clave es nueva, desaloja la entrada menos recientemente usada
// (tail) antes de insertar.
func (c *lruCache) Set(key, value string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n, ok := c.items[key]; ok {
		n.value = value
		c.moveToFrontLocked(n)
		return
	}
	if len(c.items) >= c.maxSize {
		c.evictTailLocked()
	}
	n := &lruNode{key: key, value: value}
	c.items[key] = n
	c.pushFrontLocked(n)
}

// Len devuelve el número actual de entradas (≤ maxSize).
func (c *lruCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

// Stats devuelve los contadores acumulados desde la creación. Lock-free.
func (c *lruCache) Stats() (hits, misses, evictions int64) {
	return c.hits.Load(), c.misses.Load(), c.evictions.Load()
}

// moveToFrontLocked promueve `n` a head. Asume lock tomado.
func (c *lruCache) moveToFrontLocked(n *lruNode) {
	if c.head == n {
		return
	}
	c.detachLocked(n)
	c.pushFrontLocked(n)
}

// detachLocked saca `n` de la lista (sin tocar el map). Asume lock.
func (c *lruCache) detachLocked(n *lruNode) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		c.head = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		c.tail = n.prev
	}
	n.prev, n.next = nil, nil
}

// pushFrontLocked inserta `n` al frente (head). Asume lock y que `n`
// está desconectado.
func (c *lruCache) pushFrontLocked(n *lruNode) {
	n.prev = nil
	n.next = c.head
	if c.head != nil {
		c.head.prev = n
	}
	c.head = n
	if c.tail == nil {
		c.tail = n
	}
}

// evictTailLocked elimina el nodo menos reciente y registra la
// eviction. Asume lock y que `c.tail != nil`.
func (c *lruCache) evictTailLocked() {
	if c.tail == nil {
		return
	}
	old := c.tail
	delete(c.items, old.key)
	c.detachLocked(old)
	c.evictions.Add(1)
}

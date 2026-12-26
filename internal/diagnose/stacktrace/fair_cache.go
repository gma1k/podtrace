package stacktrace

import "math"

// fairCache keeps values per scope within one entry count and one cost over
// every scope. When either is reached, the scope holding the most of it gives
// up its least recently used entry, so a scope that floods the cache displaces
// its own entries and not those of the others.
type fairCache[K comparable, V any] struct {
	maxEntries int
	maxCost    int64

	scopes  map[string]*cacheScope[K, V]
	entries int
	cost    int64
}

// cacheScope is one scope's entries in a ring, most recently used first,
// starting after the sentinel.
type cacheScope[K comparable, V any] struct {
	nodes    map[K]*cacheNode[K, V]
	sentinel cacheNode[K, V]
	cost     int64
}

type cacheNode[K comparable, V any] struct {
	key        K
	value      V
	cost       int64
	prev, next *cacheNode[K, V]
}

func newFairCache[K comparable, V any](maxEntries int, maxCost int64) *fairCache[K, V] {
	if maxCost <= 0 {
		maxCost = math.MaxInt64
	}
	return &fairCache[K, V]{maxEntries: maxEntries, maxCost: maxCost, scopes: map[string]*cacheScope[K, V]{}}
}

func (n *cacheNode[K, V]) unlink() {
	n.prev.next, n.next.prev = n.next, n.prev
}

func (s *cacheScope[K, V]) pushFront(n *cacheNode[K, V]) {
	n.prev, n.next = &s.sentinel, s.sentinel.next
	n.prev.next, n.next.prev = n, n
}

// get returns scope's value for key, marking it used.
func (c *fairCache[K, V]) get(scope string, key K) (V, bool) {
	if s := c.scopes[scope]; s != nil {
		if n := s.nodes[key]; n != nil {
			n.unlink()
			s.pushFront(n)
			return n.value, true
		}
	}
	var none V
	return none, false
}

// put stores scope's value for key, making room for it first.
func (c *fairCache[K, V]) put(scope string, key K, value V, cost int64) {
	if s := c.scopes[scope]; s != nil {
		if n := s.nodes[key]; n != nil {
			c.remove(scope, s, n)
		}
	}
	if cost > c.maxCost || c.maxEntries <= 0 {
		return
	}
	for c.entries >= c.maxEntries {
		c.evictFromLargest(func(s *cacheScope[K, V]) int64 { return int64(len(s.nodes)) })
	}
	for c.cost+cost > c.maxCost {
		c.evictFromLargest(func(s *cacheScope[K, V]) int64 { return s.cost })
	}
	s := c.scopes[scope]
	if s == nil {
		s = &cacheScope[K, V]{nodes: map[K]*cacheNode[K, V]{}}
		s.sentinel.prev, s.sentinel.next = &s.sentinel, &s.sentinel
		c.scopes[scope] = s
	}
	n := &cacheNode[K, V]{key: key, value: value, cost: cost}
	s.nodes[key] = n
	s.pushFront(n)
	s.cost += cost
	c.cost += cost
	c.entries++
}

func (c *fairCache[K, V]) remove(scope string, s *cacheScope[K, V], n *cacheNode[K, V]) {
	n.unlink()
	delete(s.nodes, n.key)
	s.cost -= n.cost
	c.cost -= n.cost
	c.entries--
	if len(s.nodes) == 0 {
		delete(c.scopes, scope)
	}
}

// evictFromLargest drops the least recently used entry of the scope holding
// the most by size. The cache must not be empty.
func (c *fairCache[K, V]) evictFromLargest(size func(*cacheScope[K, V]) int64) {
	victim, most := "", int64(-1)
	for name, s := range c.scopes {
		if held := size(s); held > most || (held == most && name < victim) {
			victim, most = name, held
		}
	}
	s := c.scopes[victim]
	c.remove(victim, s, s.sentinel.prev)
}

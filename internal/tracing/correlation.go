package tracing

import (
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"sync"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

// correlationMaxAge is how long a request's trace context waits for its
// response before it is dropped.
const correlationMaxAge = 2 * time.Minute

// idSalt makes the ids derived in this process distinct from those derived
// by every other process.
var idSalt = newIDSalt()

func newIDSalt() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return string(b)
}

// correlationKey identifies one L7 request across its request and response
// events: the request's start time, scoped to the cgroup that served it so
// two containers starting a request in the same nanosecond stay apart.
func correlationKey(e *events.Event) string {
	return strconv.FormatUint(e.CgroupID, 10) + ":" + strconv.FormatUint(e.CorrelationID, 10)
}

// deriveSpanID produces an 8-byte span id that is stable for a key within
// this process.
func deriveSpanID(key string) string {
	sum := sha256.Sum256([]byte("span\x00" + idSalt + "\x00" + key))
	return hex.EncodeToString(sum[:8])
}

// deriveTraceID produces a 16-byte trace id that is stable for a key within
// this process, used only when synthesizing a trace for context-less
// traffic.
func deriveTraceID(key string) string {
	sum := sha256.Sum256([]byte("trace\x00" + idSalt + "\x00" + key))
	return hex.EncodeToString(sum[:16])
}

// correlationEntry is the inbound trace context of a request, held until its
// response event arrives so the response (which carries no headers) can join
// the same span.
type correlationEntry struct {
	traceID      string
	parentSpanID string
	spanID       string
	flags        uint8
	state        string
	cgroup       uint64
	storedNS     int64
}

// correlationCache carries a request's inbound trace context to its response
// event.
type correlationCache struct {
	mu         sync.Mutex
	m          map[string]*list.Element
	order      *list.List
	groups     map[uint64]*list.List
	maxEntries int
	evicted    uint64
}

// correlationItem is one cached context. order holds it in store order;
// groupElement is its place in its cgroup's own store-order list, whose
// values are the elements of order.
type correlationItem struct {
	key          string
	entry        correlationEntry
	groupElement *list.Element
}

func newCorrelationCache(maxEntries int) *correlationCache {
	return &correlationCache{
		m:          make(map[string]*list.Element),
		order:      list.New(),
		groups:     make(map[uint64]*list.List),
		maxEntries: maxEntries,
	}
}

// store records a request's trace context. It first drops the entries that
// outlived correlationMaxAge, so a cache nobody sweeps on a timer (the
// agent's) does not hold contexts of abandoned requests until eviction
// takes pending ones instead.
func (c *correlationCache) store(key string, e correlationEntry) {
	now := time.Now().UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepLocked(now - int64(correlationMaxAge))
	e.storedNS = now
	if el, ok := c.m[key]; ok {
		c.removeLocked(el)
	}
	for len(c.m) > 0 && len(c.m) >= c.maxEntries {
		c.removeLocked(c.evictionVictimLocked())
		c.evicted++
	}
	group, ok := c.groups[e.cgroup]
	if !ok {
		group = list.New()
		c.groups[e.cgroup] = group
	}
	item := &correlationItem{key: key, entry: e}
	el := c.order.PushFront(item)
	item.groupElement = group.PushFront(el)
	c.m[key] = el
}

// evictionVictimLocked returns the oldest entry of the cgroup holding the
// most entries.
func (c *correlationCache) evictionVictimLocked() *list.Element {
	var victim *list.Element
	largest := 0
	for _, group := range c.groups {
		oldest := group.Back().Value.(*list.Element)
		switch {
		case group.Len() > largest:
		case group.Len() == largest && storedBefore(oldest, victim):
		default:
			continue
		}
		victim, largest = oldest, group.Len()
	}
	return victim
}

func storedBefore(a, b *list.Element) bool {
	return a.Value.(*correlationItem).entry.storedNS < b.Value.(*correlationItem).entry.storedNS
}

func (c *correlationCache) loadDelete(key string) (correlationEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.m[key]
	if !ok {
		return correlationEntry{}, false
	}
	c.removeLocked(el)
	return el.Value.(*correlationItem).entry, true
}

// sweep drops entries older than maxAge (requests that never got a response).
// The list is in store order, so it stops at the first fresh entry.
func (c *correlationCache) sweep(maxAge time.Duration) {
	cutoff := time.Now().Add(-maxAge).UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepLocked(cutoff)
}

func (c *correlationCache) sweepLocked(cutoff int64) {
	for el := c.order.Back(); el != nil; el = c.order.Back() {
		if el.Value.(*correlationItem).entry.storedNS >= cutoff {
			return
		}
		c.removeLocked(el)
	}
}

func (c *correlationCache) removeLocked(el *list.Element) {
	item := el.Value.(*correlationItem)
	if group := c.groups[item.entry.cgroup]; group != nil {
		group.Remove(item.groupElement)
		if group.Len() == 0 {
			delete(c.groups, item.entry.cgroup)
		}
	}
	delete(c.m, item.key)
	c.order.Remove(el)
}

// isCorrelatableL7 reports whether an event is one half of an L7 request/
// response pair that carries a correlation id. HTTP/1.x, HTTP/2, HTTP/3 and
// gRPC all surface as EventHTTPReq/EventHTTPResp.
func isCorrelatableL7(e *events.Event) bool {
	return e.CorrelationID != 0 &&
		(e.Type == events.EventHTTPReq || e.Type == events.EventHTTPResp)
}

package agent

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Bounds of the spans the agent's exporters hold between capture and
// delivery. Every PodTrace on a node has its own exporter, and each used to
// keep the SDK's full 2048-span queue no matter how many there were, so
// enough PodTraces pointed at a collector that accepts connections and never
// answers would hold memory without limit.
//
// The node-wide budget is shared among the exporters that are sending: an
// exporter becomes active with its first span and idle once it has held
// nothing and been handed nothing for spanQueueIdleAfter. An idle exporter
// holds no spans, so it takes no part of the budget; its next span makes it
// active again and hands it its share at once. PodTraces that match pods
// which produce nothing therefore leave the budget to the ones that do. A
// collector that stops answering keeps its exporter active (it still holds
// spans), so it stays bounded by its share.
//
// The active exporters share the budget fairly in two steps. First every
// namespace with an active exporter gets an equal part; a namespace whose
// exporters cannot use all of its part (each holds at most
// maxSpanQueuePerExporter) leaves the rest to the other namespaces. Then each
// namespace's part is split equally among its active exporters, never more
// than the SDK queue and never less than minSpanQueuePerExporter. Many
// PodTraces in one namespace therefore shrink only that namespace's shares,
// not every tenant's on the node.
const (
	nodeSpanQueueBudget     = 32768
	maxSpanQueuePerExporter = 2048
	minSpanQueuePerExporter = 64

	spanExportBatchSize = 128

	spanQueueIdleAfter = 30 * time.Second
)

// spanQueueBudget is the node-wide span budget the agent's exporters share.
type spanQueueBudget struct {
	total     int64
	idleAfter int64
	now       func() int64

	held atomic.Int64

	mu         sync.Mutex
	namespaces map[string]*namespaceSpanQueue
	lastSweep  atomic.Int64
}

// namespaceSpanQueue is one namespace's part of the budget: its exporters,
// the ones of them that are sending, and how many spans each of those may
// hold.
type namespaceSpanQueue struct {
	exporters int64
	active    map[*spanQueueShare]struct{}
	limit     atomic.Int64
}

func newSpanQueueBudget(total int64) *spanQueueBudget {
	b := &spanQueueBudget{
		total:      total,
		idleAfter:  int64(spanQueueIdleAfter),
		now:        func() int64 { return time.Now().UnixNano() },
		namespaces: map[string]*namespaceSpanQueue{},
	}
	b.lastSweep.Store(b.now())
	return b
}

// join makes room for one more exporter of namespace and returns its share.
// The share is idle until its first span.
func (b *spanQueueBudget) join(namespace string) *spanQueueShare {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	ns := b.namespaces[namespace]
	if ns == nil {
		ns = &namespaceSpanQueue{active: map[*spanQueueShare]struct{}{}}
		b.namespaces[namespace] = ns
	}
	ns.exporters++
	return &spanQueueShare{budget: b, namespace: namespace, queue: ns}
}

// exporterCount is how many exporters share the budget, sending or not.
func (b *spanQueueBudget) exporterCount() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	var n int64
	for _, ns := range b.namespaces {
		n += ns.exporters
	}
	return n
}

// activeCount is how many exporters are sending.
func (b *spanQueueBudget) activeCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, ns := range b.namespaces {
		n += len(ns.active)
	}
	return n
}

func (b *spanQueueBudget) activate(s *spanQueueShare) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s.left.Load() || s.active.Load() {
		return
	}
	s.active.Store(true)
	s.queue.active[s] = struct{}{}
	b.rebalanceLocked()
}

func (b *spanQueueBudget) leave(s *spanQueueShare) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ns := s.queue
	ns.exporters--
	if s.active.Load() {
		s.active.Store(false)
		delete(ns.active, s)
		b.rebalanceLocked()
	}
	if ns.exporters <= 0 {
		delete(b.namespaces, s.namespace)
	}
}

// sweepIdle makes idle every active exporter that holds nothing and was
// handed nothing for idleAfter, at most once per idleAfter.
func (b *spanQueueBudget) sweepIdle(now int64) {
	last := b.lastSweep.Load()
	if now-last < b.idleAfter || !b.lastSweep.CompareAndSwap(last, now) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	changed := false
	for _, ns := range b.namespaces {
		for s := range ns.active {
			if s.held.Load() == 0 && now-s.lastUsed.Load() >= b.idleAfter {
				s.active.Store(false)
				delete(ns.active, s)
				changed = true
			}
		}
	}
	if changed {
		b.rebalanceLocked()
	}
}

// rebalanceLocked hands out the budget max-min fairly among the namespaces
// with an active exporter: namespaces that need the least are served first,
// and what they cannot use is shared among the rest.
func (b *spanQueueBudget) rebalanceLocked() {
	queues := make([]*namespaceSpanQueue, 0, len(b.namespaces))
	for _, ns := range b.namespaces {
		if len(ns.active) > 0 {
			queues = append(queues, ns)
		}
	}
	slices.SortFunc(queues, func(x, y *namespaceSpanQueue) int {
		return len(x.active) - len(y.active)
	})
	remaining := b.total
	for i, ns := range queues {
		active := int64(len(ns.active))
		part := min(remaining/int64(len(queues)-i), active*maxSpanQueuePerExporter)
		remaining -= part
		ns.limit.Store(min(max(part/active, minSpanQueuePerExporter), maxSpanQueuePerExporter))
	}
}

// spanQueueShare is one exporter's part of the budget: the spans it has
// queued or is sending, against the most it may hold right now. A nil share
// places no bound beyond the SDK queue.
type spanQueueShare struct {
	budget    *spanQueueBudget
	namespace string
	queue     *namespaceSpanQueue
	held      atomic.Int64
	released  atomic.Int64
	lastUsed  atomic.Int64
	active    atomic.Bool
	left      atomic.Bool
}

// limit is how many spans the exporter may hold while the current active
// exporters share the budget.
func (s *spanQueueShare) limit() int64 {
	return s.queue.limit.Load()
}

// full reports whether a new span would be refused, so the caller can skip
// building it. An idle share is never full: its next span makes it active.
func (s *spanQueueShare) full() bool {
	return s != nil && s.active.Load() && s.held.Load() >= s.limit()
}

// wantsFlush reports whether the exporter should send its batch now rather
// than wait for the batch timeout.
func (s *spanQueueShare) wantsFlush() bool {
	if s == nil {
		return false
	}
	half := s.limit() / 2
	return half < spanExportBatchSize && s.held.Load() >= max(half, 1)
}

// acquire takes room for one span, or reports that the share is full.
func (s *spanQueueShare) acquire() bool {
	if s == nil {
		return true
	}
	now := s.budget.now()
	s.lastUsed.Store(now)
	if !s.active.Load() {
		s.budget.activate(s)
	}
	s.budget.sweepIdle(now)
	limit := s.limit()
	for {
		held := s.held.Load()
		if held >= limit || (held >= minSpanQueuePerExporter && s.budget.held.Load() >= s.budget.total) {
			return false
		}
		if s.held.CompareAndSwap(held, held+1) {
			s.budget.held.Add(1)
			return true
		}
	}
}

// release gives back the room of n spans the exporter has finished with,
// delivered or not.
func (s *spanQueueShare) release(n int) {
	if s == nil || n <= 0 {
		return
	}
	s.held.Add(-int64(n))
	s.budget.held.Add(-int64(n))
	s.released.Add(int64(n))
}

// leave returns the exporter's share to the others once it is closed.
func (s *spanQueueShare) leave() {
	if s != nil && s.left.CompareAndSwap(false, true) {
		s.budget.leave(s)
	}
}

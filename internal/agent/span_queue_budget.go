package agent

import "sync/atomic"

// Bounds of the spans the agent's exporters hold between capture and
// delivery. Every PodTrace on a node has its own exporter, and each used to
// keep the SDK's full 2048-span queue no matter how many there were, so
// enough PodTraces pointed at a collector that accepts connections and never
// answers would hold memory without limit. The node-wide budget is shared
// fairly: each exporter may hold an equal part of it, never more than the
// SDK queue and never less than minSpanQueuePerExporter. Up to
// nodeSpanQueueBudget/maxSpanQueuePerExporter exporters every one keeps the
// full queue, as before.
const (
	nodeSpanQueueBudget     = 32768
	maxSpanQueuePerExporter = 2048
	minSpanQueuePerExporter = 64
)

// spanQueueBudget is the node-wide span budget the agent's exporters share.
type spanQueueBudget struct {
	total     int64
	exporters atomic.Int64
}

func newSpanQueueBudget(total int64) *spanQueueBudget {
	return &spanQueueBudget{total: total}
}

// join makes room for one more exporter and returns its share.
func (b *spanQueueBudget) join() *spanQueueShare {
	if b == nil {
		return nil
	}
	b.exporters.Add(1)
	return &spanQueueShare{budget: b}
}

// spanQueueShare is one exporter's part of the budget: the spans it has
// queued or is sending, against the most it may hold right now. A nil share
// places no bound beyond the SDK queue.
type spanQueueShare struct {
	budget *spanQueueBudget
	held   atomic.Int64
	left   atomic.Bool
}

// limit is how many spans the exporter may hold while the current number of
// exporters share the budget.
func (s *spanQueueShare) limit() int64 {
	n := max(s.budget.exporters.Load(), 1)
	return min(max(s.budget.total/n, minSpanQueuePerExporter), maxSpanQueuePerExporter)
}

// full reports whether a new span would be refused, so the caller can skip
// building it.
func (s *spanQueueShare) full() bool {
	return s != nil && s.held.Load() >= s.limit()
}

// acquire takes room for one span, or reports that the share is full.
func (s *spanQueueShare) acquire() bool {
	if s == nil {
		return true
	}
	limit := s.limit()
	for {
		held := s.held.Load()
		if held >= limit {
			return false
		}
		if s.held.CompareAndSwap(held, held+1) {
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
}

// leave returns the exporter's share to the others once it is closed.
func (s *spanQueueShare) leave() {
	if s != nil && s.left.CompareAndSwap(false, true) {
		s.budget.exporters.Add(-1)
	}
}

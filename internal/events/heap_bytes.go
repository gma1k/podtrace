package events

import (
	"unsafe"

	"github.com/gma1k/podtrace/internal/safeconv"
)

// HeapBytes is what keeping e costs on the heap: the struct, its stack and its
// strings, each rounded up as the allocator does.
func (e *Event) HeapBytes() int64 {
	n := allocatedBytes(int64(unsafe.Sizeof(*e))) + allocatedBytes(8*int64(len(e.Stack)))
	for _, s := range [...]string{e.PeerSrcIP, e.PeerDstIP, e.ProcessName, e.Target, e.Details,
		e.TraceID, e.SpanID, e.ParentSpanID, e.TraceState, e.HTTPMethod} {
		n += allocatedBytes(int64(len(s)))
	}
	return n
}

// allocatedBytes estimates the size class the allocator serves n bytes from.
func allocatedBytes(n int64) int64 {
	step := int64(16)
	switch {
	case n > 512:
		step = 128
	case n > 256:
		step = 32
	}
	return (n + step - 1) / step * step
}

// StackShown reports whether the report's stack section would show e's stack:
// that of an operation at least minLatencyNS long, or of a lock or a query of
// any length.
func (e *Event) StackShown(minLatencyNS int64) bool {
	return e.Type == EventLockContention || e.Type == EventDBQuery ||
		minLatencyNS <= 0 || e.LatencyNS >= safeconv.Int64ToUint64(minLatencyNS)
}

// StackRead reports whether anything reads e's stack: the stack section, or
// for a context switch the CPU profile.
func (e *Event) StackRead(minLatencyNS int64) bool {
	return e.Type == EventSchedSwitch || e.StackShown(minLatencyNS)
}

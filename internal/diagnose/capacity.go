package diagnose

import (
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/memlimit"
)

// What the event buffer may hold of the container's memory, the least it holds
// however small that is, and what an event's slots in the buffer's slices cost
// with their room to grow.
const (
	bufferShareOfMemory = 0.25
	minimumBufferBytes  = 8 << 20
	bufferSlotBytes     = 48
)

// containerMemoryLimit is memlimit.ContainerLimit, replaceable in tests.
var containerMemoryLimit = memlimit.ContainerLimit

// defaultBufferBytes is how many bytes of events a diagnostician keeps before
// it starts sampling, or 0 for no bound but config.MaxEvents when the
// container has no memory limit.
func defaultBufferBytes() int64 {
	limit, ok := containerMemoryLimit()
	if !ok {
		return 0
	}
	return max(int64(float64(limit)*bufferShareOfMemory), minimumBufferBytes)
}

// bufferedEventBytes is what keeping e in the buffer costs, its enrichment
// being shared.
func bufferedEventBytes(e *events.Event) int64 {
	return e.HeapBytes() + bufferSlotBytes
}

// fullLocked reports whether the buffer has no room for one more event that
// costs cost.
func (d *Diagnostician) fullLocked(cost int64) bool {
	return len(d.events) >= d.maxEvents || d.outOfBytesLocked(cost)
}

func (d *Diagnostician) outOfBytesLocked(cost int64) bool {
	return d.maxBytes > 0 && d.heldBytes+cost > d.maxBytes
}

// BufferMemoryBound is the memory bound that made the buffer sample, its own
// or that of the session's buffer its events come from, or 0 when no memory
// bound did.
func (d *Diagnostician) BufferMemoryBound() int64 {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.memoryBound == 0 && d.sessionSampling != nil {
		return d.sessionSampling.memoryBound
	}
	return d.memoryBound
}

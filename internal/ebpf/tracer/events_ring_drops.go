package tracer

import (
	"go.uber.org/zap"

	"github.com/gma1k/podtrace/internal/logger"
	"github.com/gma1k/podtrace/internal/metricsexporter"
)

const (
	eventsRingDropMapName = "events_ring_drops"
	eventsRingFullReason  = "ringbuf_full"
)

// readEventsRingDrops sums, over every CPU, the records the kernel could not
// reserve on the shared events ring because it was full.
func readEventsRingDrops(m perCPUCounterMap) (uint64, error) {
	var perCPU []uint64
	if err := m.Lookup(uint32(0), &perCPU); err != nil {
		return 0, err
	}
	var total uint64
	for _, v := range perCPU {
		total += v
	}
	return total, nil
}

// pollEventsRingDrops reports the records lost to a full events ring since
// the previous poll as kernel event loss.
func (t *Tracer) pollEventsRingDrops() {
	if t.collection == nil {
		return
	}
	m := t.collection.Maps[eventsRingDropMapName]
	if m == nil {
		return
	}
	t.recordEventsRingDrops(m)
}

func (t *Tracer) recordEventsRingDrops(m perCPUCounterMap) {
	total, err := readEventsRingDrops(m)
	if err != nil {
		logger.Debug("Reading the events ring drop counter failed", zap.Error(err))
		return
	}
	previous := t.eventsRingDrops.Swap(total)
	if total <= previous {
		return
	}
	delta := total - previous
	metricsexporter.RecordRingBufferDrops(delta)
	t.reportDrop(eventsRingFullReason, int(min(delta, uint64(1<<31-1))))
	logger.Debug("Kernel dropped events because the events ring buffer was full",
		zap.Uint64("count", delta))
}

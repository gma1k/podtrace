package metricsexporter

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestKernelRingFullDropsAddToTheRingBufferDropCounter(t *testing.T) {
	before := testutil.ToFloat64(ringBufferDropsCounter)
	RecordRingBufferDrops(7)
	RecordRingBufferDrop()
	if got := testutil.ToFloat64(ringBufferDropsCounter) - before; got != 8 {
		t.Errorf("ring buffer drops grew by %v, want 8", got)
	}
}

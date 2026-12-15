package agent

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/gma1k/podtrace/internal/ebpf/kernelagg"
)

func TestKernelAggPressureCountsCoarsenedBucketsByGrowth(t *testing.T) {
	m := NewMetrics()

	m.RecordKernelAggPressure(kernelagg.Pressure{BucketCoarsened: 4})
	m.RecordKernelAggPressure(kernelagg.Pressure{BucketCoarsened: 4})
	m.RecordKernelAggPressure(kernelagg.Pressure{BucketCoarsened: 11})

	if got := testutil.ToFloat64(m.KernelAggRows.WithLabelValues("bucket_coarsened")); got != 11 {
		t.Errorf("bucket_coarsened = %v, want 11", got)
	}
}

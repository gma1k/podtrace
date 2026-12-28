package profiling

import (
	"context"
	"testing"

	"github.com/gma1k/podtrace/internal/ebpf/oncpu"
	"github.com/gma1k/podtrace/internal/events"
)

func TestAnAllZeroBuildIDIsNotResolvedAsAnAddress(t *testing.T) {
	names := newFakeNamer()
	p := NewContinuousProfiler(namingFactory(&namingResolver{}), func(uint64) (events.K8sMetadata, bool) {
		return events.K8sMetadata{Namespace: "shop", WorkloadName: "w"}, true
	})
	sample := oncpu.Sample{CgroupID: 7, PID: 1, Frames: located(0, 0x401000), Count: 1}
	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{sample}})
	if got := p.Snapshot(context.Background())[0].Frames[0].Frame; got != "[build-id 00000000]+0x401000" {
		t.Errorf("frame = %q, want the file offset shown as one", got)
	}

	p.UseBuildIDs(names)
	mixed := oncpu.Sample{CgroupID: 7, PID: 1, Frames: append(located(0xab, 0x10), sample.Frames...), Count: 1}
	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{sample, mixed}})
	if names.named != 1 {
		t.Errorf("named %d frames, want only the one whose build ID identifies a file", names.named)
	}
}

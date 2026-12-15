package tracer

import (
	"testing"

	"github.com/cilium/ebpf"

	"github.com/gma1k/podtrace/internal/system"
)

var olderKernel = system.KernelVersion{Major: 6, Minor: 12, Patch: 40}

func freeListSpec() *ebpf.CollectionSpec {
	return &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{
		"kafka_topic_names": {Type: ebpf.LRUHash, KeySize: 8, ValueSize: 128, MaxEntries: 256},
		"fastcgi_reqs":      {Type: ebpf.LRUHash, KeySize: 8, ValueSize: 64, MaxEntries: 1024},
		"http_pipelines":    {Type: ebpf.LRUHash, KeySize: 8, ValueSize: 1160, MaxEntries: 1024},
		"agg_metrics":       {Type: ebpf.LRUHash, KeySize: 40, ValueSize: 24, MaxEntries: 65536},
		"quic_cgroup_seen":  {Type: ebpf.LRUCPUHash, KeySize: 16, ValueSize: 16, MaxEntries: 1024},
		"target_cgroup_ids": {Type: ebpf.Hash, KeySize: 8, ValueSize: 1, MaxEntries: 4096},
	}}
}

func TestSmallLRUMapsGrowPastTheCPUsFreeLists(t *testing.T) {
	spec := freeListSpec()
	raiseLRUMapsForFreeLists(spec, 16, olderKernel)

	want := map[string]uint32{
		"kafka_topic_names": 4096,
		"fastcgi_reqs":      4096,
		"http_pipelines":    4096,
		"agg_metrics":       65536,
		"quic_cgroup_seen":  1024,
		"target_cgroup_ids": 4096,
	}
	for name, entries := range want {
		if got := spec.Maps[name].MaxEntries; got != entries {
			t.Errorf("%s: MaxEntries = %d, want %d", name, got, entries)
		}
	}
}

func TestTheRaiseStaysWithinItsMemoryBudgetCheapestFirst(t *testing.T) {
	spec := freeListSpec()
	raiseLRUMapsForFreeLists(spec, 512, olderKernel)

	floor := uint32(512 * lruFreeNodesPerCPU * 2)
	if got := spec.Maps["kafka_topic_names"].MaxEntries; got != floor {
		t.Errorf("the cheapest map was not raised: %d", got)
	}
	if got := spec.Maps["fastcgi_reqs"].MaxEntries; got != floor {
		t.Errorf("the second cheapest map was not raised: %d", got)
	}
	if got := spec.Maps["http_pipelines"].MaxEntries; got != 1024 {
		t.Errorf("a map past the budget was raised to %d", got)
	}
}

func TestKernelsWithTheUpstreamFixKeepTheirSizes(t *testing.T) {
	for _, kernel := range []system.KernelVersion{{Major: 6, Minor: 16}, {Major: 7, Minor: 1}} {
		spec := freeListSpec()
		raiseLRUMapsForFreeLists(spec, 64, kernel)
		if got := spec.Maps["kafka_topic_names"].MaxEntries; got != 256 {
			t.Errorf("kernel %s: kafka_topic_names raised to %d", kernel, got)
		}
	}
}

func TestNoCPUCountLeavesTheMapsAlone(t *testing.T) {
	spec := freeListSpec()
	raiseLRUMapsForFreeLists(spec, 0, olderKernel)
	if got := spec.Maps["kafka_topic_names"].MaxEntries; got != 256 {
		t.Errorf("kafka_topic_names raised to %d without a CPU count", got)
	}
}

func TestEntrySizesRoundUpToEightBytes(t *testing.T) {
	for in, want := range map[uint32]uint32{0: 0, 1: 8, 8: 8, 9: 16, 1160: 1160, 1161: 1168} {
		if got := align8(in); got != want {
			t.Errorf("align8(%d) = %d, want %d", in, got, want)
		}
	}
}

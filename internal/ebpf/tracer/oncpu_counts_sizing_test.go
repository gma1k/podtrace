package tracer

import (
	"testing"

	"github.com/cilium/ebpf"

	"github.com/gma1k/podtrace/internal/ebpf/oncpu"
)

func TestTheOnCPUCountsMapGrowsWithTheCPUs(t *testing.T) {
	spec := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{
		oncpu.CountsMapName: {Type: ebpf.Hash, MaxEntries: oncpu.MinCountEntries},
	}}
	raiseOnCPUCounts(spec, 96)
	if got := spec.Maps[oncpu.CountsMapName].MaxEntries; got != oncpu.CountEntriesFor(96) {
		t.Errorf("MaxEntries = %d, want %d", got, oncpu.CountEntriesFor(96))
	}
	raiseOnCPUCounts(spec, 4)
	if got := spec.Maps[oncpu.CountsMapName].MaxEntries; got != oncpu.CountEntriesFor(96) {
		t.Errorf("the counts map shrank to %d", got)
	}
}

func TestTheOnCPUCountsSizingSkipsAMissingOrForeignMap(t *testing.T) {
	raiseOnCPUCounts(&ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{}}, 96)
	spec := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{
		oncpu.CountsMapName: {Type: ebpf.LRUHash, MaxEntries: 16},
	}}
	raiseOnCPUCounts(spec, 96)
	if got := spec.Maps[oncpu.CountsMapName].MaxEntries; got != 16 {
		t.Errorf("a counts map of another type was resized to %d", got)
	}
}

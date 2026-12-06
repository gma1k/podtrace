package tracer

import (
	"testing"

	"github.com/cilium/ebpf"

	"github.com/gma1k/podtrace/internal/ebpf/oncpu"
)

func swapBuildIDStacksAvailable(t *testing.T, available bool) {
	t.Helper()
	original := buildIDStacksAvailable
	buildIDStacksAvailable = func() bool { return available }
	t.Cleanup(func() { buildIDStacksAvailable = original })
}

func stacksSpec() *ebpf.CollectionSpec {
	return &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{
		oncpu.StacksMapName: {Type: ebpf.StackTrace, KeySize: 4, ValueSize: 8 * 64, MaxEntries: 8192},
	}}
}

func TestTheSamplersStacksRecordBuildIDsWhereTheKernelAllowsIt(t *testing.T) {
	swapBuildIDStacksAvailable(t, true)
	spec := stacksSpec()
	if !recordOnCPUStacksWithBuildIDs(spec) {
		t.Fatal("a kernel that creates build-ID stack maps was not used")
	}
	m := spec.Maps[oncpu.StacksMapName]
	if m.Flags&oncpu.BuildIDStackFlags == 0 || m.ValueSize != oncpu.BuildIDStackValueSize || m.MaxEntries != 8192 {
		t.Errorf("map = flags %#x value %d entries %d", m.Flags, m.ValueSize, m.MaxEntries)
	}
}

func TestAKernelRefusingBuildIDStacksKeepsThePlainMap(t *testing.T) {
	swapBuildIDStacksAvailable(t, false)
	spec := stacksSpec()
	if recordOnCPUStacksWithBuildIDs(spec) {
		t.Fatal("build-ID stacks switched on where the kernel refused them")
	}
	if m := spec.Maps[oncpu.StacksMapName]; m.Flags != 0 || m.ValueSize != 8*64 {
		t.Errorf("map changed to flags %#x value %d", m.Flags, m.ValueSize)
	}
}

func TestAnObjectWithoutTheSamplersStackMapIsLeftAlone(t *testing.T) {
	swapBuildIDStacksAvailable(t, true)
	if recordOnCPUStacksWithBuildIDs(&ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{}}) {
		t.Error("switched on build IDs for a map that is not there")
	}
	spec := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{
		oncpu.StacksMapName: {Type: ebpf.Hash, KeySize: 4, ValueSize: 8},
	}}
	if recordOnCPUStacksWithBuildIDs(spec) || spec.Maps[oncpu.StacksMapName].Flags != 0 {
		t.Error("switched on build IDs for a map that is not a stack map")
	}
}

func TestTheBuildIDProbeAnswersWithoutPrivilegesToo(t *testing.T) {
	_ = buildIDStacksAvailable()
}

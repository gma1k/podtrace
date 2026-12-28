package profiling

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/diagnose/stacktrace"
	"github.com/gma1k/podtrace/internal/ebpf/oncpu"
	"github.com/gma1k/podtrace/internal/events"
)

type fakeNamer struct {
	known     map[stacktrace.BuildID]bool
	scopes    map[string]bool
	teaches   map[uint32][]stacktrace.BuildID
	learned   []uint32
	cgroups   []uint64
	named     int
	described int
}

func newFakeNamer() *fakeNamer {
	return &fakeNamer{known: map[stacktrace.BuildID]bool{}, scopes: map[string]bool{}, teaches: map[uint32][]stacktrace.BuildID{}}
}

func (n *fakeNamer) Known(_ string, id stacktrace.BuildID) bool { return n.known[id] }

func (n *fakeNamer) Learn(scope string, _ uint64, pid uint32) {
	n.scopes[scope] = true
	n.learned = append(n.learned, pid)
	for _, id := range n.teaches[pid] {
		n.known[id] = true
	}
}

func (n *fakeNamer) LearnCgroups(cgroups map[uint64]string) {
	for cgroupID, scope := range cgroups {
		n.scopes[scope] = true
		n.cgroups = append(n.cgroups, cgroupID)
	}
}

func (n *fakeNamer) Name(scope string, id stacktrace.BuildID, offset uint64) string {
	n.scopes[scope] = true
	n.named++
	return fmt.Sprintf("fn_%x_%x", id[0], offset)
}

func (n *fakeNamer) Describe(scope string, id stacktrace.BuildID, offset uint64) string {
	n.scopes[scope] = true
	n.described++
	return fmt.Sprintf("file_%x+0x%x", id[0], offset)
}

func buildID(b byte) [oncpu.BuildIDSize]byte {
	var id [oncpu.BuildIDSize]byte
	id[0] = b
	return id
}

func located(b byte, offsets ...uint64) []oncpu.Frame {
	out := make([]oncpu.Frame, len(offsets))
	for i, off := range offsets {
		out[i] = oncpu.Frame{BuildID: buildID(b), HasBuildID: true, Address: off}
	}
	return out
}

func buildIDProfiler(t *testing.T, names BuildIDNamer) *ContinuousProfiler {
	t.Helper()
	p := NewContinuousProfiler(nil, func(cgroupID uint64) (events.K8sMetadata, bool) {
		return events.K8sMetadata{Namespace: "shop", WorkloadName: fmt.Sprintf("w%d", cgroupID)}, true
	})
	p.UseBuildIDs(names)
	return p
}

func TestStacksOfOneBinaryInManyProcessesAndReplicasMergeIntoOne(t *testing.T) {
	names := newFakeNamer()
	p := buildIDProfiler(t, names)
	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{
		{CgroupID: 7, PID: 101, Frames: located(0xaa, 0x8f687, 0x1000), Count: 3},
		{CgroupID: 7, PID: 102, Frames: located(0xaa, 0x8f687, 0x1000), Count: 4},
		{CgroupID: 7, PID: 103, Frames: located(0xaa, 0x8f687, 0x1000), Count: 5},
	}})

	p.mu.Lock()
	stacks := p.cur.workloads[WorkloadKey{Namespace: "shop", Workload: "w7"}].stacks
	seen := len(p.cur.seen)
	p.mu.Unlock()
	if len(stacks) != 1 {
		t.Fatalf("kept %d stacks, want the three processes' stack merged into one", len(stacks))
	}
	for s, c := range stacks {
		if s.pid != 0 || s.cgroupID != 0 || c != 12 {
			t.Errorf("stack pid=%d cgroup=%d count=%d, want a process-free stack counting 12", s.pid, s.cgroupID, c)
		}
	}
	if seen != 0 {
		t.Errorf("noted %d processes for stacks that need none to be named", seen)
	}

	profiles := p.Snapshot(context.Background())
	if len(profiles) != 1 || profiles[0].Frames[0].Frame != "fn_aa_8f687" || profiles[0].Frames[0].Count != 12 {
		t.Errorf("profile = %+v, want fn_aa_8f687 counting 12", profiles)
	}
	ws := p.Stacks(context.Background(), StackSelection{})
	if len(ws) != 1 || len(ws[0].Stacks) != 1 || strings.Join(ws[0].Stacks[0].Frames, ";") != "fn_aa_1000;fn_aa_8f687" {
		t.Errorf("flame graph stacks = %+v", ws)
	}
}

func TestAStackWithARawAddressInItStaysWithItsProcess(t *testing.T) {
	p := buildIDProfiler(t, newFakeNamer())
	mixed := append(located(0xaa, 0x10), oncpu.Frame{Address: 0x7f0000001234})
	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{
		{CgroupID: 7, PID: 101, Frames: mixed, Count: 1},
		{CgroupID: 7, PID: 102, Frames: mixed, Count: 1},
	}})
	p.mu.Lock()
	defer p.mu.Unlock()
	stacks := p.cur.workloads[WorkloadKey{Namespace: "shop", Workload: "w7"}].stacks
	if len(stacks) != 2 {
		t.Fatalf("kept %d stacks, want one per process: a raw address means something only in its own", len(stacks))
	}
	for s := range stacks {
		if s.pid == 0 || s.cgroupID != 7 {
			t.Errorf("stack lost its process: pid=%d cgroup=%d", s.pid, s.cgroupID)
		}
		if _, ok := p.cur.seen[processKey{pid: s.pid, cgroupID: 7}]; !ok {
			t.Errorf("process %d not noted for naming its raw frame", s.pid)
		}
	}
}

func TestEachNewProcessIsLearnedOnceAndAnUnknownFileSendsTheIndexToItsCgroup(t *testing.T) {
	names := newFakeNamer()
	names.teaches[101] = []stacktrace.BuildID{buildID(0xaa)}
	p := buildIDProfiler(t, names)

	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{
		{CgroupID: 7, PID: 101, Frames: located(0xaa, 0x10), Count: 1},
		{CgroupID: 8, PID: 201, Frames: located(0xbb, 0x10), Count: 1},
		{CgroupID: 9, PID: 301, Stack: []uint64{0x400000}, Count: 1},
	}})
	if fmt.Sprint(names.learned) != "[101 201]" {
		t.Errorf("learned %v, want the two processes with build-ID frames", names.learned)
	}
	if fmt.Sprint(names.cgroups) != "[8]" {
		t.Errorf("scanned cgroups %v, want only the one whose file is still unknown", names.cgroups)
	}

	names.learned = nil
	names.known[buildID(0xbb)] = true
	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{
		{CgroupID: 7, PID: 101, Frames: located(0xaa, 0x20), Count: 1},
		{CgroupID: 7, PID: 102, Frames: located(0xaa, 0x20), Count: 1},
	}})
	if fmt.Sprint(names.learned) != "[102]" {
		t.Errorf("learned %v, want only the new process", names.learned)
	}

	names.learned = nil
	names.known[buildID(0xaa)] = false
	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{{CgroupID: 7, PID: 101, Frames: located(0xaa, 0x30), Count: 1}}})
	if fmt.Sprint(names.learned) != "[101]" {
		t.Errorf("learned %v, want a known process read again while its file is unknown", names.learned)
	}
}

func TestADrainLearnsFromABoundedNumberOfProcessesAndCgroups(t *testing.T) {
	names := newFakeNamer()
	p := buildIDProfiler(t, names)
	var samples []oncpu.Sample
	for i := 0; i < maxLearnedPIDsPerDrain+10; i++ {
		samples = append(samples, oncpu.Sample{CgroupID: uint64(i + 1), PID: uint32(1000 + i), Frames: located(0xcc, 0x10), Count: 1})
	}
	p.learnBuildIDs(samples)
	if len(names.learned) != maxLearnedPIDsPerDrain {
		t.Errorf("learned %d processes, want %d", len(names.learned), maxLearnedPIDsPerDrain)
	}
	if len(names.cgroups) != maxLearnedCgroupsPerDrain {
		t.Errorf("scanned %d cgroups, want %d", len(names.cgroups), maxLearnedCgroupsPerDrain)
	}
}

func TestADrainNamesEachDistinctFrameOnceWithinItsBound(t *testing.T) {
	names := newFakeNamer()
	p := buildIDProfiler(t, names)
	p.learnBuildIDs([]oncpu.Sample{
		{CgroupID: 7, PID: 1, Frames: append(located(0xaa, 0x10, 0x20), oncpu.Frame{Address: 0x7f00}), Count: 1},
		{CgroupID: 7, PID: 2, Frames: located(0xaa, 0x10), Count: 1},
	})
	if names.named != 2 {
		t.Errorf("named %d frames, want the 2 distinct located ones", names.named)
	}

	names.named = 0
	offsets := make([]uint64, config.MaxStackDepth)
	var samples []oncpu.Sample
	for i := 0; len(samples)*config.MaxStackDepth <= maxPrimedFramesPerDrain; i++ {
		for j := range offsets {
			offsets[j] = uint64(i*config.MaxStackDepth + j + 1)
		}
		samples = append(samples, oncpu.Sample{CgroupID: 7, PID: 9, Frames: located(0xdd, offsets...), Count: 1})
	}
	p.learnBuildIDs(samples)
	if names.named != maxPrimedFramesPerDrain {
		t.Errorf("named %d frames in one drain, want the bound %d", names.named, maxPrimedFramesPerDrain)
	}
}

func TestLearnedProcessesAreRememberedInTwoGenerations(t *testing.T) {
	var l learnedProcesses
	if !l.first(processKey{pid: 1}) || l.first(processKey{pid: 1}) {
		t.Fatal("a process is new once")
	}
	for pid := uint32(2); pid <= maxRememberedLearnedPIDs; pid++ {
		l.first(processKey{pid: pid})
	}
	if !l.first(processKey{pid: maxRememberedLearnedPIDs + 1}) {
		t.Fatal("a new process was taken as seen")
	}
	if l.first(processKey{pid: 1}) {
		t.Error("a process one generation old was taken as new")
	}
}

func TestWithoutANamerABuildIDFrameIsShownByIDAndOffset(t *testing.T) {
	p := NewContinuousProfiler(nil, func(uint64) (events.K8sMetadata, bool) {
		return events.K8sMetadata{Namespace: "shop", WorkloadName: "w"}, true
	})
	p.UseBuildIDs(nil)
	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{{CgroupID: 7, PID: 1, Frames: located(0xab, 0x42), Count: 1}}})
	profiles := p.Snapshot(context.Background())
	if len(profiles) != 1 || profiles[0].Frames[0].Frame != "[build-id ab000000]+0x42" {
		t.Errorf("profile = %+v", profiles)
	}
	(*ContinuousProfiler)(nil).UseBuildIDs(newFakeNamer())
}

func TestPastTheLookupBudgetABuildIDFrameIsDescribedWithoutReadingFiles(t *testing.T) {
	names := newFakeNamer()
	f := &frameNames{ctx: context.Background(), buildIDs: names, memo: map[frameMemoKey]string{}, budget: 1}
	first := stackFrame{located: true, buildID: buildID(1), addr: 0x10}
	second := stackFrame{located: true, buildID: buildID(1), addr: 0x20}
	if got := f.name("shop", stackKey{}, first); got != "fn_1_10" {
		t.Errorf("within the budget = %q", got)
	}
	if got := f.name("shop", stackKey{}, second); got != "file_1+0x20" {
		t.Errorf("past the budget = %q, want the description", got)
	}
	if f.name("shop", stackKey{}, first) != "fn_1_10" || names.named != 1 || names.described != 1 {
		t.Errorf("a remembered frame was named again (named %d described %d)", names.named, names.described)
	}
}

func TestAStackKeyKeepsAtMostTheDeepestStackTheSamplerRecords(t *testing.T) {
	offsets := make([]uint64, config.MaxStackDepth+5)
	for i := range offsets {
		offsets[i] = uint64(i)
	}
	key, ok := newSampledStackKey(oncpu.Sample{PID: 1, CgroupID: 7, Frames: located(0xaa, offsets...)})
	if !ok {
		t.Fatal("no key")
	}
	frames := key.stackFrames()
	if len(frames) != config.MaxStackDepth || frames[0].addr != 0 || !frames[0].located {
		t.Errorf("kept %d frames starting %+v; a located frame at offset 0 is a real frame", len(frames), frames[0])
	}
	if _, ok := newSampledStackKey(oncpu.Sample{PID: 1, Frames: []oncpu.Frame{{Address: 0}}}); ok {
		t.Error("a stack of only empty raw frames was kept")
	}
	if _, ok := newSampledStackKey(oncpu.Sample{PID: 1, Stack: []uint64{0x10}}); !ok {
		t.Error("a raw-address sample was not kept")
	}
}

func TestADamagedStackKeyDecodesUpToTheDamage(t *testing.T) {
	good, _ := newFramesKey(1, 7, []stackFrame{{addr: 0x10}})
	for _, tail := range []string{"\x01short", "\x09abcdefgh", "\x00abc"} {
		k := stackKey{frames: good.frames + tail}
		if got := k.stackFrames(); len(got) != 1 || got[0].addr != 0x10 {
			t.Errorf("tail %q decoded as %+v", tail, got)
		}
	}
}

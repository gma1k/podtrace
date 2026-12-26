package profiling

import (
	"context"
	"fmt"
	"testing"

	"github.com/gma1k/podtrace/internal/diagnose/stacktrace"
	"github.com/gma1k/podtrace/internal/ebpf/oncpu"
	"github.com/gma1k/podtrace/internal/events"
)

type scopedNamer struct {
	learned map[string]string
	cgroups map[uint64]string
}

func (n *scopedNamer) Known(string, stacktrace.BuildID) bool { return false }

func (n *scopedNamer) Learn(scope string, cgroupID uint64, pid uint32) {
	n.learned[fmt.Sprintf("%d/%d", cgroupID, pid)] = scope
}

func (n *scopedNamer) LearnCgroups(cgroups map[uint64]string) { n.cgroups = cgroups }

func (n *scopedNamer) Name(scope string, _ stacktrace.BuildID, _ uint64) string {
	return "named_in_" + scope
}

func (n *scopedNamer) Describe(scope string, id stacktrace.BuildID, offset uint64) string {
	return n.Name(scope, id, offset)
}

func TestOneBuildIDInTwoNamespacesIsLearnedAndNamedInEach(t *testing.T) {
	namer := &scopedNamer{learned: map[string]string{}}
	p := NewContinuousProfiler(nil, func(cgroupID uint64) (events.K8sMetadata, bool) {
		ns := map[uint64]string{7: "shop", 8: "attacker"}[cgroupID]
		return events.K8sMetadata{Namespace: ns, WorkloadName: "w"}, ns != ""
	})
	p.UseBuildIDs(namer)
	p.IngestOnCPU(oncpu.Drained{Samples: []oncpu.Sample{
		{CgroupID: 7, PID: 1, Frames: located(0xaa, 0x10), Count: 1},
		{CgroupID: 8, PID: 2, Frames: located(0xaa, 0x10), Count: 1},
		{CgroupID: 8, PID: 1, Frames: located(0xaa, 0x10), Count: 1},
		{CgroupID: 9, PID: 3, Frames: located(0xaa, 0x10), Count: 1},
	}})
	if got := fmt.Sprint(namer.learned); got != "map[7/1:shop 8/1:attacker 8/2:attacker]" {
		t.Errorf("learned %s", got)
	}
	if got := fmt.Sprint(namer.cgroups); got != "map[7:shop 8:attacker]" {
		t.Errorf("looked for cgroups %s", got)
	}
	profiles := p.Snapshot(context.Background())
	if len(profiles) != 2 {
		t.Fatalf("profiles = %+v", profiles)
	}
	for _, w := range profiles {
		if len(w.Frames) != 1 || w.Frames[0].Frame != "named_in_"+w.Namespace {
			t.Errorf("%s reads %+v", w.Namespace, w.Frames)
		}
	}
	for _, w := range p.Stacks(context.Background(), StackSelection{}) {
		for _, s := range w.Stacks {
			if fmt.Sprint(s.Frames) != "[named_in_"+w.Namespace+"]" {
				t.Errorf("%s flame graph reads %v", w.Namespace, s.Frames)
			}
		}
	}
}

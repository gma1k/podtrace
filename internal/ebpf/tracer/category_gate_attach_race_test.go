package tracer

import (
	"testing"

	"github.com/cilium/ebpf/link"

	"github.com/gma1k/podtrace/internal/ebpf/probes"
)

var categoriesWithoutUSDT = []string{"net", "fs", "cpu", "proc", "dns", "crypto"}

func disablingAttach(tr *Tracer, attached map[probes.ProbeGroup]*fakeLink) func(probes.ProbeGroup, string, []uint32) []link.Link {
	return func(g probes.ProbeGroup, _ string, _ []uint32) []link.Link {
		l := &fakeLink{}
		attached[g] = l
		if g == probes.GroupUSDT {
			if err := tr.SetEnabledCategories(categoriesWithoutUSDT); err != nil {
				panic(err)
			}
		}
		return []link.Link{l}
	}
}

func TestAGroupDisabledDuringATargetAttachIsNotKept(t *testing.T) {
	tr := &Tracer{probeGroups: map[probes.ProbeGroup][]link.Link{}}
	attached := map[probes.ProbeGroup]*fakeLink{}
	tr.attachContainerGroupFn = disablingAttach(tr, attached)

	if err := tr.SetContainerTargets([]ContainerProbeTarget{{ID: "containeraaaa", PIDs: []uint32{1}}}); err != nil {
		t.Fatal(err)
	}

	set := tr.containerUprobes["containeraaaa"]
	if got := len(set.links[probes.GroupUSDT]); got != 0 {
		t.Errorf("usdt kept %d links after the CRs turned the category off mid-attach", got)
	}
	if got := attached[probes.GroupUSDT].closes.Load(); got != 1 {
		t.Errorf("the usdt link was closed %d times, want 1", got)
	}
	if got := len(set.links[probes.GroupTLS]); got != 1 || attached[probes.GroupTLS].closes.Load() != 0 {
		t.Errorf("tls links = %d, closes = %d; an enabled group must keep its link", got, attached[probes.GroupTLS].closes.Load())
	}
}

func TestAGroupDisabledDuringARescanAttachIsNotKept(t *testing.T) {
	tr := &Tracer{probeGroups: map[probes.ProbeGroup][]link.Link{}}
	set := newContainerUprobeSet(nil)
	tr.containerUprobes = map[string]*containerUprobeSet{"containeraaaa": set}
	attached := map[probes.ProbeGroup]*fakeLink{}
	tr.attachContainerGroupFn = disablingAttach(tr, attached)

	tr.attachRescannedBinaries("containeraaaa", set, []uint32{7}, map[uint32]processIdentity{7: {}}, nil)

	if got := len(set.links[probes.GroupUSDT]); got != 0 || attached[probes.GroupUSDT].closes.Load() != 1 {
		t.Errorf("usdt links = %d, closes = %d; want the link closed, not kept", got, attached[probes.GroupUSDT].closes.Load())
	}
	if len(set.links[probes.GroupDatabase]) != 1 {
		t.Error("an enabled group lost its link")
	}
}

func TestAGroupDisabledAgainDuringItsReattachIsNotKept(t *testing.T) {
	tr := &Tracer{probeGroups: map[probes.ProbeGroup][]link.Link{}}
	set := newContainerUprobeSet([]uint32{1})
	tr.containerUprobes = map[string]*containerUprobeSet{"containeraaaa": set}
	attached := map[probes.ProbeGroup]*fakeLink{}
	tr.attachContainerGroupFn = disablingAttach(tr, attached)

	if got := tr.reattachContainerGroupUprobes(probes.GroupUSDT); got != 0 {
		t.Errorf("reattached = %d, want 0", got)
	}
	if len(set.links[probes.GroupUSDT]) != 0 || attached[probes.GroupUSDT].closes.Load() != 1 {
		t.Error("a reattach that raced a disable kept its link")
	}
}

func TestAReattachOfAnEnabledGroupIsKept(t *testing.T) {
	tr := &Tracer{probeGroups: map[probes.ProbeGroup][]link.Link{}}
	set := newContainerUprobeSet([]uint32{1})
	tr.containerUprobes = map[string]*containerUprobeSet{"containeraaaa": set}
	tr.attachContainerGroupFn = func(probes.ProbeGroup, string, []uint32) []link.Link {
		return []link.Link{&fakeLink{}, &fakeLink{}}
	}

	if got := tr.reattachContainerGroupUprobes(probes.GroupDatabase); got != 2 {
		t.Errorf("reattached = %d, want 2", got)
	}
	if len(set.links[probes.GroupDatabase]) != 2 {
		t.Error("the reattached links were not recorded")
	}
}

func TestAReattachAfterStopClosesItsLinks(t *testing.T) {
	tr := &Tracer{probeGroups: map[probes.ProbeGroup][]link.Link{}}
	set := newContainerUprobeSet([]uint32{1})
	tr.containerUprobes = map[string]*containerUprobeSet{"containeraaaa": set}
	l := &fakeLink{}
	tr.attachContainerGroupFn = func(probes.ProbeGroup, string, []uint32) []link.Link {
		tr.probeGroupsMu.Lock()
		tr.probesClosed = true
		tr.probeGroupsMu.Unlock()
		return []link.Link{l}
	}

	if got := tr.reattachContainerGroupUprobes(probes.GroupDatabase); got != 0 || l.closes.Load() != 1 {
		t.Errorf("reattached = %d, closes = %d after Stop", got, l.closes.Load())
	}
}

func TestCommittingIntoASetWithoutLinksCreatesThem(t *testing.T) {
	tr := &Tracer{}
	set := &containerUprobeSet{}
	l := &fakeLink{}
	if disabled := tr.commitContainerLinksLocked(set, map[probes.ProbeGroup][]link.Link{probes.GroupPool: {l}}); len(disabled) != 0 {
		t.Fatalf("disabled = %d", len(disabled))
	}
	if len(set.links[probes.GroupPool]) != 1 {
		t.Error("the link was not recorded")
	}
}

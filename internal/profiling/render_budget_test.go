package profiling

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"runtime"
	"testing"

	"github.com/google/pprof/profile"
)

func allocatedBy(f func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestPprofRenderingSharesOneLabelSetPerWorkload(t *testing.T) {
	const n = 100_000
	ws := []WorkloadStacks{{Namespace: "shop", Workload: "checkout"}, {Namespace: "shop", Workload: "cart"}}
	for i := 0; i < n; i++ {
		ws[i%2].Stacks = append(ws[i%2].Stacks, NamedStack{Frames: []string{fmt.Sprintf("f%d", i%500)}, Count: 1})
	}
	perStack := allocatedBy(func() { _ = WritePprof(io.Discard, ws, true) }) / n
	if perStack > 600 {
		t.Fatalf("rendering allocates %d bytes per stack, want the label set shared", perStack)
	}

	var out bytes.Buffer
	if err := WritePprof(&out, ws, true); err != nil {
		t.Fatal(err)
	}
	p, err := profile.Parse(&out)
	if err != nil {
		t.Fatal(err)
	}
	per := map[string]int{}
	for _, s := range p.Sample {
		per[s.Label["workload"][0]]++
	}
	if per["shop/checkout"] != n/2 || per["shop/cart"] != n/2 {
		t.Fatalf("samples per workload label = %v", per)
	}
}

func TestFairSharesGiveSmallWorkloadsAllTheirStacks(t *testing.T) {
	for _, tc := range []struct {
		sizes, want []int
	}{
		{nil, []int{}},
		{[]int{10, 1 << 20}, []int{10, maxRenderedStacks - 10}},
		{[]int{1 << 20, 1 << 20}, []int{maxRenderedStacks / 2, maxRenderedStacks / 2}},
		{[]int{5, 7}, []int{5, 7}},
	} {
		got := fairShares(tc.sizes, maxRenderedStacks)
		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("fairShares(%v) = %v, want %v", tc.sizes, got, tc.want)
		}
	}
}

func overBudgetProfiler(extra int) *ContinuousProfiler {
	p := NewContinuousProfiler(namingFactory(&namingResolver{}), nil)
	big := &workloadStacks{stacks: map[stackKey]int{}}
	for i := 0; i < maxRenderedStacks+extra; i++ {
		s, _ := newStackKey(1, 0, []uint64{uint64(0x1000 + i)})
		big.stacks[s] = 1
		if i < 10 {
			big.stacks[s] = 100
		}
	}
	small := &workloadStacks{stacks: map[stackKey]int{}}
	for i := 0; i < 3; i++ {
		s, _ := newStackKey(2, 0, []uint64{uint64(0x9000 + i)})
		small.stacks[s] = 2
	}
	p.cur.workloads[WorkloadKey{Namespace: "hog", Workload: "big"}] = big
	p.cur.workloads[WorkloadKey{Namespace: "quiet", Workload: "small"}] = small
	return p
}

func TestAFlameGraphOverTheRenderBudgetKeepsTheBusiestStacksAndItsTotals(t *testing.T) {
	const extra = 1000
	p := overBudgetProfiler(extra)
	got := p.Stacks(context.Background(), StackSelection{})
	if len(got) != 2 {
		t.Fatalf("workloads = %d", len(got))
	}
	hog, quiet := got[0], got[1]
	if len(quiet.Stacks) != 3 {
		t.Fatalf("quiet workload kept %d stacks, want all 3", len(quiet.Stacks))
	}
	if len(hog.Stacks) != maxRenderedStacks-3+1 {
		t.Fatalf("hog workload rendered %d stacks, want its share plus the omitted frame", len(hog.Stacks))
	}
	total := 0
	for _, s := range hog.Stacks {
		total += s.Count
	}
	if want := 10*100 + maxRenderedStacks + extra - 10; total != want {
		t.Fatalf("hog samples = %d, want all %d kept in the graph", total, want)
	}
	last := hog.Stacks[len(hog.Stacks)-1]
	if len(last.Frames) != 1 || last.Frames[0] != OmittedStacksFrame || last.Count != extra+3 {
		t.Fatalf("last stack = %+v, want the omitted frame with %d samples", last, extra+3)
	}
	for _, s := range hog.Stacks[:10] {
		if s.Count != 100 {
			t.Fatalf("busiest stacks were not kept first: %+v", s)
		}
	}
}

func TestTheOmittedFrameSurvivesAFoldedMerge(t *testing.T) {
	p := overBudgetProfiler(5)
	var node bytes.Buffer
	if err := WriteFolded(&node, p.Stacks(context.Background(), StackSelection{Namespace: "hog"})); err != nil {
		t.Fatal(err)
	}
	merged, err := ParseFolded(io.MultiReader(bytes.NewReader(node.Bytes()), bytes.NewReader(node.Bytes())))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range merged[0].Stacks {
		if len(s.Frames) == 1 && s.Frames[0] == OmittedStacksFrame {
			if s.Count != 2*5 {
				t.Fatalf("omitted samples after merging two nodes = %d, want 10", s.Count)
			}
			return
		}
	}
	t.Fatal("merged graph lost the omitted frame")
}

func TestAFlameGraphWithinTheBudgetHasNoOmittedFrame(t *testing.T) {
	p := NewContinuousProfiler(namingFactory(&namingResolver{}), nil)
	exportSamples(t, p, schedSample("shop", "checkout", 1, 0x100), schedSample("shop", "checkout", 1, 0x200))
	for _, ws := range p.Stacks(context.Background(), StackSelection{}) {
		for _, s := range ws.Stacks {
			if s.Frames[0] == OmittedStacksFrame {
				t.Fatal("an omitted frame was added under the budget")
			}
		}
	}
}

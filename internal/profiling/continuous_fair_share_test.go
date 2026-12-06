package profiling

import (
	"context"
	"fmt"
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func exportSamples(t *testing.T, p *ContinuousProfiler, batch ...*events.Event) {
	t.Helper()
	if err := p.Export(context.Background(), batch); err != nil {
		t.Fatalf("Export: %v", err)
	}
}

func fillNamespace(t *testing.T, p *ContinuousProfiler, namespace string, workloads, samplesEach int) {
	t.Helper()
	for i := 0; i < workloads; i++ {
		for n := 0; n < samplesEach; n++ {
			exportSamples(t, p, schedSample(namespace, fmt.Sprintf("w%03d", i), 1, 0x100))
		}
	}
}

func TestAWorkloadOfANamespaceBelowItsShareDisplacesTheLeastSampledOfTheBusiest(t *testing.T) {
	p := NewContinuousProfiler(namingFactory(&namingResolver{}), nil)
	fillNamespace(t, p, "hog", maxProfiledWorkloads, 2)
	for key, ws := range p.cur.workloads {
		if key.Workload != "w007" && key.Workload != "w150" {
			ws.samples++
		}
	}

	exportSamples(t, p, schedSample("quiet", "api", 2, 0x300))

	if _, ok := p.cur.workloads[WorkloadKey{Namespace: "quiet", Workload: "api"}]; !ok {
		t.Fatal("the quiet namespace's workload was refused")
	}
	if _, ok := p.cur.workloads[WorkloadKey{Namespace: "hog", Workload: "w150"}]; ok {
		t.Fatal("w150 is still tracked, want the least sampled hog workload with the greatest name evicted")
	}
	if got := p.Dropped(); got != 2 {
		t.Fatalf("dropped = %d, want the evicted workload's 2 samples", got)
	}
	if p.cur.namespaces["hog"] != maxProfiledWorkloads-1 || p.cur.namespaces["quiet"] != 1 {
		t.Fatalf("namespaces = %v", p.cur.namespaces)
	}
	found := false
	for _, wp := range p.Snapshot(context.Background()) {
		found = found || wp.Namespace == "quiet"
	}
	if !found {
		t.Fatal("snapshot has no profile for the quiet namespace")
	}
}

func TestAWorkloadOfANamespaceAtItsShareIsRefused(t *testing.T) {
	p := NewContinuousProfiler(namingFactory(&namingResolver{}), nil)
	fillNamespace(t, p, "hog", maxProfiledWorkloads/2, 1)
	fillNamespace(t, p, "quiet", maxProfiledWorkloads/2, 1)

	exportSamples(t, p, schedSample("quiet", "late", 1, 0x100))
	if _, ok := p.cur.workloads[WorkloadKey{Namespace: "quiet", Workload: "late"}]; ok {
		t.Fatal("a namespace at its share displaced another workload")
	}
	if got := p.Dropped(); got != 1 {
		t.Fatalf("dropped = %d, want the refused sample counted", got)
	}
}

func TestNoNamespaceOverItsShareMeansANewcomerIsRefused(t *testing.T) {
	p := NewContinuousProfiler(namingFactory(&namingResolver{}), nil)
	for i := 0; i < maxProfiledWorkloads; i++ {
		exportSamples(t, p, schedSample(fmt.Sprintf("ns%03d", i), "api", 1, 0x100))
	}
	exportSamples(t, p, schedSample("late", "api", 1, 0x100))
	if len(p.cur.workloads) != maxProfiledWorkloads || p.Dropped() != 1 {
		t.Fatalf("workloads = %d, dropped = %d; want the newcomer refused", len(p.cur.workloads), p.Dropped())
	}
}

func TestEqualNamespacesOverTheirShareGiveUpWorkloadsInNameOrder(t *testing.T) {
	p := NewContinuousProfiler(namingFactory(&namingResolver{}), nil)
	fillNamespace(t, p, "b", maxProfiledWorkloads/2, 1)
	fillNamespace(t, p, "a", maxProfiledWorkloads/2, 1)

	exportSamples(t, p, schedSample("c", "api", 1, 0x100))
	if p.cur.namespaces["a"] != maxProfiledWorkloads/2-1 || p.cur.namespaces["b"] != maxProfiledWorkloads/2 {
		t.Fatalf("namespaces = %v, want a to give up a workload before b", p.cur.namespaces)
	}
	if _, ok := p.cur.workloads[WorkloadKey{Namespace: "a", Workload: fmt.Sprintf("w%03d", maxProfiledWorkloads/2-1)}]; ok {
		t.Fatal("want the greatest workload name evicted among equally sampled ones")
	}
}

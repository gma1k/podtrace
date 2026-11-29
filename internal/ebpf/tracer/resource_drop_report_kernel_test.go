//go:build bpf_loadtest && linux

package tracer

import (
	"testing"

	"github.com/cilium/ebpf/rlimit"

	"github.com/gma1k/podtrace/internal/resource"
)

func TestKernelResourceMonitorsReportSupersededReadingsAsDrops(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("cannot raise memlock: %v", err)
	}
	tr, err := NewTracer()
	if err != nil {
		t.Skipf("cannot load the podtrace object here: %v", err)
	}
	t.Cleanup(func() { _ = tr.Stop() })

	reported := map[string]int{}
	tr.SetDropReporter(func(reason string, n int) { reported[reason] += n })
	if tr.resourceMgr.reportDrop == nil {
		t.Fatal("resource monitors are not wired to the tracer's drop reporter")
	}
	tr.resourceMgr.reportDrop(resource.ResourceReadingReplacedReason, 1)
	if reported[resource.ResourceReadingReplacedReason] != 1 {
		t.Fatalf("reported = %v, want the superseded reading to reach the tracer's drop reporter", reported)
	}
}

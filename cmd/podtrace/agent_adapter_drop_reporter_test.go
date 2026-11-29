package main

import (
	"testing"

	"github.com/gma1k/podtrace/internal/ebpf"
	"github.com/gma1k/podtrace/pkg/tracer"
)

type dropReportingTracer struct {
	ebpf.TracerInterface
	report func(reason string, n int)
}

func (d *dropReportingTracer) SetDropReporter(report func(reason string, n int)) {
	d.report = report
}

func TestAgentAdapterForwardsTheDropReporterToTheTracer(t *testing.T) {
	inner := &dropReportingTracer{}
	var backend tracer.TracerBackend = &ebpfBackendAdapter{tr: inner}
	reporter, ok := backend.(tracer.DropReporter)
	if !ok {
		t.Fatal("the agent backend must implement tracer.DropReporter, or the engine never wires kernel drop accounting")
	}

	got := map[string]int{}
	reporter.SetDropReporter(func(reason string, n int) { got[reason] += n })
	if inner.report == nil {
		t.Fatal("the drop reporter did not reach the eBPF tracer")
	}
	inner.report("channel_full", 3)
	if got["channel_full"] != 3 {
		t.Fatalf("reported = %v, want 3 channel_full drops", got)
	}

	var plain tracer.TracerBackend = &ebpfBackendAdapter{tr: struct{ ebpf.TracerInterface }{}}
	if r, ok := plain.(tracer.DropReporter); ok {
		r.SetDropReporter(func(string, int) {})
	}
}

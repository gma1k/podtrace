package tracer

import (
	"errors"
	"testing"
)

type fakePerCPUCounters struct {
	values map[uint32][]uint64
	err    error
}

func (f *fakePerCPUCounters) Lookup(key, valueOut interface{}) error {
	if f.err != nil {
		return f.err
	}
	*valueOut.(*[]uint64) = append([]uint64(nil), f.values[key.(uint32)]...)
	return nil
}

func TestHTTPPipelineDropsReportEachReasonsIncrease(t *testing.T) {
	tr := &Tracer{}
	got := map[string][]int{}
	tr.SetDropReporter(func(reason string, n int) { got[reason] = append(got[reason], n) })
	m := &fakePerCPUCounters{values: map[uint32][]uint64{0: {2, 1}, 1: {0, 0}, 2: {5, 0}}}
	tr.recordHTTPPipelineDrops(m)
	tr.recordHTTPPipelineDrops(m)
	m.values[0] = []uint64{2, 4}
	m.values[1] = []uint64{1, 0}
	m.values[2] = []uint64{5, 2}
	tr.recordHTTPPipelineDrops(m)

	if v := got[httpPipelineFullReason]; len(v) != 2 || v[0] != 3 || v[1] != 3 {
		t.Errorf("%s reported %v, want [3 3]", httpPipelineFullReason, v)
	}
	if v := got[httpPipelineCapReason]; len(v) != 1 || v[0] != 1 {
		t.Errorf("%s reported %v, want [1]", httpPipelineCapReason, v)
	}
	if v := got[httpPipelineUnframedReason]; len(v) != 2 || v[0] != 5 || v[1] != 2 {
		t.Errorf("%s reported %v, want [5 2]", httpPipelineUnframedReason, v)
	}
}

func TestHTTPPipelineDropsIgnoreALookupFailure(t *testing.T) {
	tr := &Tracer{}
	called := false
	tr.SetDropReporter(func(string, int) { called = true })
	tr.recordHTTPPipelineDrops(&fakePerCPUCounters{err: errors.New("gone")})
	if called {
		t.Error("a failed read must not report a drop")
	}
}

func TestHTTPPipelineDropsNeedALoadedCollection(t *testing.T) {
	tr := &Tracer{}
	tr.pollHTTPPipelineDrops()
}

package tracker

import (
	"fmt"
	"testing"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
)

func TestEventsFindTheirSpanThroughTheIndex(t *testing.T) {
	tt := NewTraceTracker()
	for i := 0; i < 50; i++ {
		tt.ProcessEvent(&events.Event{TraceID: "t", SpanID: fmt.Sprintf("s%d", i%10)}, nil)
	}
	tr := tt.traces["t"]
	if len(tr.Spans) != 10 || len(tr.spanIndex) != 10 {
		t.Fatalf("spans = %d, index = %d", len(tr.Spans), len(tr.spanIndex))
	}
	for _, s := range tr.Spans {
		if len(s.Events) != 5 || tr.spanIndex[s.SpanID] != s {
			t.Fatalf("span %s holds %d events", s.SpanID, len(s.Events))
		}
	}
}

func TestATraceBuiltWithoutTheIndexGetsOne(t *testing.T) {
	tt := NewTraceTracker()
	first := &Span{SpanID: "a"}
	tr := &Trace{TraceID: "t", Spans: []*Span{first, {SpanID: "a"}, {SpanID: "b"}}}
	if got := tt.findOrCreateSpan(tr, &events.Event{TraceID: "t", SpanID: "a"}); got != first {
		t.Fatal("the first span with the id was not found")
	}
	if got := tt.findOrCreateSpan(tr, &events.Event{TraceID: "t", SpanID: "b"}); got != tr.Spans[2] {
		t.Fatal("span b not found")
	}
}

func TestAFullTraceRefusesNewSpansAndStillFindsItsOwn(t *testing.T) {
	orig := config.MaxSpansPerTrace
	config.MaxSpansPerTrace = 3
	t.Cleanup(func() { config.MaxSpansPerTrace = orig })
	tt := NewTraceTracker()
	for i := 0; i < 5; i++ {
		tt.ProcessEvent(&events.Event{TraceID: "t", SpanID: fmt.Sprintf("s%d", i)}, nil)
	}
	tt.ProcessEvent(&events.Event{TraceID: "t", SpanID: "s1"}, nil)
	tr := tt.traces["t"]
	if len(tr.Spans) != 3 || len(tr.spanIndex) != 3 || len(tr.spanIndex["s1"].Events) != 2 {
		t.Fatalf("spans = %d, index = %d", len(tr.Spans), len(tr.spanIndex))
	}
}

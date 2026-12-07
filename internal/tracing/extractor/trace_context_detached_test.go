package extractor

import (
	"strings"
	"testing"
	"unsafe"

	"github.com/gma1k/podtrace/internal/tracing/context"
)

func pointsInto(s, block string) bool {
	if s == "" || block == "" {
		return false
	}
	start := uintptr(unsafe.Pointer(unsafe.StringData(block)))
	p := uintptr(unsafe.Pointer(unsafe.StringData(s)))
	return p >= start && p < start+uintptr(len(block))
}

func TestW3CContextSharesNoMemoryWithTheCapturedHeaders(t *testing.T) {
	details := "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\n" +
		"tracestate: vendor=opaque\n" +
		"x-captured: " + strings.Repeat("v", 4000) + "\n"

	tc := NewHTTPExtractor().ExtractFromRawHeaders(details)
	if tc == nil {
		t.Fatal("no trace context extracted")
	}
	if tc.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || tc.ParentSpanID != "00f067aa0ba902b7" || tc.State != "vendor=opaque" || tc.Flags != 0x01 {
		t.Fatalf("extracted %+v, want the traceparent and tracestate values", tc)
	}
	for name, v := range map[string]string{"TraceID": tc.TraceID, "ParentSpanID": tc.ParentSpanID, "State": tc.State} {
		if pointsInto(v, details) {
			t.Errorf("%s points into the captured headers and keeps them alive", name)
		}
	}
}

func TestB3ContextSharesNoMemoryWithTheCapturedHeaders(t *testing.T) {
	details := "x-b3-traceid: 463ac35c9f6413ad48485a3953bb6124\n" +
		"x-b3-spanid: a2fb4a1d1a96d312\n" +
		"x-captured: " + strings.Repeat("v", 4000) + "\n"

	tc := NewHTTPExtractor().ExtractFromRawHeaders(details)
	if tc == nil {
		t.Fatal("no trace context extracted")
	}
	if tc.TraceID != "463ac35c9f6413ad48485a3953bb6124" || tc.ParentSpanID != "a2fb4a1d1a96d312" {
		t.Fatalf("extracted %+v, want the B3 ids", tc)
	}
	if pointsInto(tc.TraceID, details) || pointsInto(tc.ParentSpanID, details) {
		t.Error("the B3 ids point into the captured headers and keep them alive")
	}
}

func TestDetachKeepsEveryFieldAndANilContext(t *testing.T) {
	if detach(nil) != nil {
		t.Fatal("detach(nil) must stay nil")
	}
	tc := detach(&context.TraceContext{TraceID: "t", SpanID: "s", ParentSpanID: "p", State: "st", Flags: 1})
	if tc.TraceID != "t" || tc.SpanID != "s" || tc.ParentSpanID != "p" || tc.State != "st" || tc.Flags != 1 {
		t.Fatalf("detach changed the context: %+v", tc)
	}
}

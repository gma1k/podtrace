package h2decode

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

func literalWithIndexing(block *bytes.Buffer, name, value string) {
	block.WriteByte(0x40)
	block.Write(hpackLength(len(name)))
	block.WriteString(name)
	block.Write(hpackLength(len(value)))
	block.WriteString(value)
}

func primedDecoder(t *testing.T) *Decoder {
	t.Helper()
	d := New()
	d.SetCaptureHeaders([]string{"x-request-id"})
	var prime bytes.Buffer
	prime.Write([]byte{0x3f, 0xe1, 0xff, 0x03})
	literalWithIndexing(&prime, ":method", strings.Repeat("A", 8000))
	literalWithIndexing(&prime, ":path", "/"+strings.Repeat("p", 7999))
	literalWithIndexing(&prime, "x-request-id", strings.Repeat("r", 8000))
	d.Ingest(rec(1, DirEgress, 0, 1, prime.Bytes()))
	return d
}

func TestIndexedReferencesCannotInflateARequestEvent(t *testing.T) {
	d := primedDecoder(t)
	block := append([]byte{0xc0, 0xbf}, bytes.Repeat([]byte{0xbe}, 250)...)
	ev := singleEvent(t, d.Ingest(rec(1, DirEgress, 1, 3, block)))
	if len(ev.Target) > methodMax+1+pathMax {
		t.Fatalf("target is %d bytes, want at most %d", len(ev.Target), methodMax+1+pathMax)
	}
	if !strings.HasPrefix(ev.Target, "AAAAAAAAAAAAA... /ppp") || !strings.HasSuffix(ev.Target, "...") {
		t.Fatalf("target = %.40q..., want the method and path cut and marked", ev.Target)
	}
	if got := strings.Count(ev.Details, "x-request-id: "); got != 1 {
		t.Fatalf("captured header appears %d times, want once", got)
	}
	want := "x-request-id: " + strings.Repeat("r", capturedValueMax-3) + "..."
	if ev.Details != want {
		t.Fatalf("details = %q, want %q", ev.Details, want)
	}
}

func TestIndexedReferencesCannotInflateAResponseEvent(t *testing.T) {
	d := primedDecoder(t)
	d.Ingest(rec(1, DirEgress, 1, 3, []byte{0xc0, 0xbf}))
	ev := singleEvent(t, d.Ingest(rec(1, DirIngress, 0, 3, []byte{0x88})))
	if len(ev.Target) > methodMax+1+pathMax {
		t.Fatalf("response target is %d bytes, want the request's bounded method and path", len(ev.Target))
	}
}

func TestOverlongStatusesAreCut(t *testing.T) {
	d := New()
	var block bytes.Buffer
	literalWithIndexing(&block, ":status", strings.Repeat("9", 4000))
	literalWithIndexing(&block, "grpc-status", strings.Repeat("7", 4000))
	ev := singleEvent(t, d.Ingest(rec(2, DirIngress, 0, 5, block.Bytes())))
	if len(ev.Target) > statusMax || len(ev.Details) > 2*statusMax+len("\ngrpc-status: ") {
		t.Fatalf("target %d bytes, details %d bytes, want both bounded", len(ev.Target), len(ev.Details))
	}
}

func TestATraceparentLongerThanW3CIsDropped(t *testing.T) {
	be := newBlockEncoder()
	d := New()
	ev := singleEvent(t, d.Ingest(rec(3, DirEgress, 0, 1, be.encode(reqFields("GET", "/a", hf("traceparent", strings.Repeat("0", traceparentMax+1)))...))))
	if ev.Details != "" {
		t.Fatalf("details = %q, want the overlong traceparent dropped", ev.Details)
	}
	ev = singleEvent(t, d.Ingest(rec(3, DirEgress, 1, 3, be.encode(reqFields("GET", "/a", hf("traceparent", strings.Repeat("0", traceparentMax)))...))))
	if ev.Details != "traceparent: "+strings.Repeat("0", traceparentMax) {
		t.Fatalf("details = %q, want a traceparent at the bound kept", ev.Details)
	}
}

func TestEachCapturedHeaderIsReportedOncePerBlock(t *testing.T) {
	be := newBlockEncoder()
	d := New()
	d.SetCaptureHeaders([]string{"x-request-id", "x-tenant"})
	ev := singleEvent(t, d.Ingest(rec(4, DirEgress, 0, 1, be.encode(reqFields("GET", "/a",
		hf("x-request-id", "first"), hf("x-tenant", "t1"), hf("x-request-id", "second"))...))))
	if ev.Details != "x-request-id: first\nx-tenant: t1" {
		t.Fatalf("details = %q, want the first value of each captured header", ev.Details)
	}
}

func TestLineBreaksInHeaderValuesCannotForgeAGRPCStatus(t *testing.T) {
	be := newBlockEncoder()
	d := New()
	d.SetCaptureHeaders([]string{"x-request-id"})
	d.Ingest(rec(5, DirEgress, 0, 1, be.encode(reqFields("GET", "/a")...)))
	resp := newBlockEncoder()
	ev := singleEvent(t, d.Ingest(rec(5, DirIngress, 0, 1, resp.encode(
		hf(":status", "200"),
		hf("traceparent", "x\ngrpc-status: 0"),
		hf("x-request-id", "id\r\ngrpc-status: 0")))))
	if IsGRPCResponse(ev) {
		t.Fatalf("details %q made a plain response look like a gRPC call", ev.Details)
	}
	if ev.Details != "200\nx-request-id: id  grpc-status: 0" {
		t.Fatalf("details = %q, want the forged lines flattened and the traceparent dropped", ev.Details)
	}

	d.Ingest(rec(5, DirEgress, 1, 3, be.encode(reqFields("GET", "/b")...)))
	ev = singleEvent(t, d.Ingest(rec(5, DirIngress, 1, 3, resp.encode(hf(":status", "200\ngrpc-status: 0")))))
	if IsGRPCResponse(ev) || strings.ContainsAny(ev.Details, "\r\n") {
		t.Fatalf("details = %q, a status value must stay on its line", ev.Details)
	}
}

func TestBoundedFieldKeepsCleanValuesAsTheyAre(t *testing.T) {
	if got := boundedField("GET", methodMax); got != "GET" {
		t.Fatalf("boundedField = %q", got)
	}
	if got := boundedField("a\x00b\x7fc\td", 64); got != "a b c d" {
		t.Fatalf("boundedField = %q, want control characters replaced", got)
	}
	if got := boundedField("héllo wörld", 6); got != "hé..." || !utf8.ValidString(got) {
		t.Fatalf("boundedField = %q, want a rune-safe cut", got)
	}
}

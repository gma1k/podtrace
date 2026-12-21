package h3stream

import (
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/ebpf/h3decode"
	"github.com/gma1k/podtrace/internal/events"
)

const peerChosenTraceparent = "00-deadbeefdeadbeefdeadbeefdeadbeef-1111111111111111-01"

func TestAResponseSectionCarriesNoTraceparent(t *testing.T) {
	var c collector
	a := NewAssembler(c.collect)
	feed(a, 0x3300, 0, 0, frame(frameTypeHeaders, fieldSection(
		[]byte{0xd9},
		qpackLiteralName("traceparent", peerChosenTraceparent),
	)))
	if len(c.sections) != 1 {
		t.Fatalf("got %d sections, want 1", len(c.sections))
	}
	if sec := c.sections[0]; sec.Status != 200 || sec.Traceparent != "" {
		t.Fatalf("section = %+v, want the status without the peer's traceparent", sec)
	}
}

func TestAPeerResponseSectionCannotChooseTheTraceOfAClientCall(t *testing.T) {
	var c collector
	a := NewAssembler(c.collect)
	feed(a, 0x3400, 0, 0, frame(frameTypeHeaders, fieldSection(
		[]byte{0xd9},
		qpackLiteralName("traceparent", peerChosenTraceparent),
	)))
	stash := NewSectionStash(time.Minute, 8)
	key := SectionKey{Conn: 0x3400}
	stash.Put(key, c.sections[0])
	sec, ok := stash.Take(key)
	if !ok {
		t.Fatal("response section not stashed")
	}
	txn := &h3decode.Txn{IsClient: true, Method: "GET", Path: "/"}
	EnrichTxn(txn, sec)
	for _, ev := range txn.Events() {
		if ev.Type == events.EventHTTPReq && ev.Details != "" {
			t.Fatalf("request details = %q, want no traceparent from the response", ev.Details)
		}
	}
	if txn.Status != 200 {
		t.Fatalf("status = %d, want the response status still used", txn.Status)
	}
}

func TestEnrichTxnTakesATraceparentOnlyFromARequestSection(t *testing.T) {
	txn := &h3decode.Txn{IsClient: true}
	if !EnrichTxn(txn, Section{Status: 200, Traceparent: peerChosenTraceparent}) || txn.Traceparent != "" {
		t.Fatalf("txn = %+v, want the status without the traceparent", txn)
	}
	server := &h3decode.Txn{Status: 200}
	if !EnrichTxn(server, Section{Method: "GET", Traceparent: peerChosenTraceparent}) || server.Traceparent != peerChosenTraceparent {
		t.Fatalf("txn = %+v, want the caller's traceparent", server)
	}
}

func TestATrailerSectionIsNotStashed(t *testing.T) {
	stash := NewSectionStash(time.Minute, 8)
	key := SectionKey{Conn: 1}
	stash.Put(key, Section{Traceparent: peerChosenTraceparent})
	if _, ok := stash.Take(key); ok {
		t.Fatal("a section with no pseudo-header was stashed")
	}
}

func TestSectionStringsLoseTheirControlCharacters(t *testing.T) {
	var c collector
	a := NewAssembler(c.collect)
	feed(a, 0x3500, 0, 0, frame(frameTypeHeaders, fieldSection(
		qpackStaticNameLiteral(15, "GET\x00"),
		qpackStaticNameLiteral(1, "/a\ntraceparent: "+peerChosenTraceparent),
		qpackLiteralName("traceparent", "00-aa\n-bb-01"),
	)))
	if len(c.sections) != 1 {
		t.Fatalf("got %d sections, want 1", len(c.sections))
	}
	sec := c.sections[0]
	if sec.Method != "GET " || sec.Path != "/a traceparent: "+peerChosenTraceparent || sec.Traceparent != "" {
		t.Fatalf("section = %+v", sec)
	}
}

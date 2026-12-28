package h3decode

import (
	"testing"

	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/tracing/extractor"
)

func recordWithHeaders(flags byte, client bool, values []string, fromResponse []bool) []byte {
	rec := buildRecordFull(1000, 200, client, "GET", "/x", "", flags, 0, 0, nil, nil)
	for i, v := range values {
		rec[hdrLenOffset+i] = byte(len(v))
		if fromResponse[i] {
			rec[hdrLenOffset+i] |= hdrFromResponse
		}
		copy(rec[hdrValOffset+i*hdrValMax:], v)
	}
	return rec
}

func parsedEvents(t *testing.T, names []string, rec []byte) []*events.Event {
	t.Helper()
	txn, ok := NewDecoder(names).ParseRecord(rec)
	if !ok {
		t.Fatal("record not parsed")
	}
	return txn.Events()
}

func TestAPeersResponseHeadersStayOffTheRequestEvent(t *testing.T) {
	names := []string{"x-b3-traceid", "x-b3-spanid", "x-request-id"}
	values := []string{"deadbeefdeadbeefdeadbeefdeadbeef", "1111111111111111", "r-1"}
	evs := parsedEvents(t, names, recordWithHeaders(0, true, values, []bool{true, true, false}))
	if len(evs) != 2 {
		t.Fatalf("%d events", len(evs))
	}
	if evs[0].Details != "x-request-id: r-1" {
		t.Fatalf("request details = %q", evs[0].Details)
	}
	if want := "200\nx-b3-traceid: " + values[0] + "\nx-b3-spanid: " + values[1] + "\nx-request-id: r-1"; evs[1].Details != want {
		t.Fatalf("response details = %q, want %q", evs[1].Details, want)
	}
	for _, ev := range evs {
		if tc := extractor.NewHTTPExtractor().ExtractFromEvent(ev); tc != nil {
			t.Fatalf("event type %d joins the peer's trace %s", ev.Type, tc.TraceID)
		}
	}
}

func TestAFullWidthResponseHeaderKeepsItsWholeValue(t *testing.T) {
	value := "0123456789012345678901234567890123456789012345678901234567890123"
	txn, _ := NewDecoder([]string{"x-long"}).ParseRecord(recordWithHeaders(0, true, []string{value}, []bool{true}))
	if len(txn.Headers) != 1 || txn.Headers[0].Value != value || !txn.Headers[0].FromResponse {
		t.Fatalf("headers = %+v", txn.Headers)
	}
}

func TestAResponseOnlyTransactionsHeadersComeFromTheResponse(t *testing.T) {
	txn, _ := NewDecoder([]string{"x-request-id"}).ParseRecord(recordWithHeaders(FlagResponseOnly, false, []string{"r-1"}, []bool{false}))
	txn.Flags = 0
	evs := txn.Events()
	if len(evs) != 2 || evs[0].Details != "" || evs[1].Details != "200\nx-request-id: r-1" {
		t.Fatalf("events = %+v", evs)
	}
}

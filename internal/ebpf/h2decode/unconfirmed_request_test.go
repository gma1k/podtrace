package h2decode

import (
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

const unconfirmedRequest = flagUnconfirmed | flagRequestSide

func unconfirmedRec(conn uint64, seq, stream uint32, block []byte) *RawRecord {
	r := rec(conn, DirIngress, seq, stream, block)
	r.Flags |= unconfirmedRequest
	r.Timestamp = uint64(1000 + stream)
	return r
}

func confirmRec(conn uint64) *RawRecord {
	return &RawRecord{ConnID: conn, Direction: DirEgress, Kind: kindConfirm}
}

func TestARequestWaitsForItsServerToSpeakHTTP2(t *testing.T) {
	d := New()
	enc := newBlockEncoder()
	for i, path := range []string{"/third", "/first", "/second"} {
		stream := []uint32{5, 1, 3}[i]
		if evs := d.Ingest(unconfirmedRec(1, uint32(i), stream, enc.encode(reqFields("GET", path)...))); len(evs) != 0 {
			t.Fatalf("%s was reported before the server answered: %+v", path, evs[0])
		}
	}
	evs := d.Ingest(confirmRec(1))
	var targets []string
	for _, ev := range evs {
		targets = append(targets, ev.Target)
	}
	if got := strings.Join(targets, ","); got != "GET /first,GET /second,GET /third" {
		t.Fatalf("released %q, want the three requests oldest first", got)
	}
	if evs := d.Ingest(confirmRec(1)); len(evs) != 0 {
		t.Fatalf("a repeated confirmation released %d events again", len(evs))
	}
	resp := singleEvent(t, d.Ingest(rec(1, DirEgress, 0, 3, newBlockEncoder().encode(hf(":status", "200")))))
	if resp.Target != "GET /second" {
		t.Fatalf("response target = %q, want its request", resp.Target)
	}
	if got := d.Stats().Unconfirmed; got != 0 {
		t.Fatalf("Unconfirmed = %d, want 0", got)
	}
}

func TestAConfirmationOvertakingItsRequestLetsTheRequestThrough(t *testing.T) {
	d := New()
	d.Ingest(confirmRec(2))
	ev := singleEvent(t, d.Ingest(unconfirmedRec(2, 0, 1, newBlockEncoder().encode(reqFields("GET", "/race")...))))
	if ev.Target != "GET /race" {
		t.Fatalf("target = %q", ev.Target)
	}
}

func TestAResponseConfirmsARequestWhoseConfirmationWasLost(t *testing.T) {
	d := New()
	d.Ingest(unconfirmedRec(3, 0, 1, newBlockEncoder().encode(reqFields("GET", "/lost")...)))
	evs := d.Ingest(rec(3, DirEgress, 0, 1, newBlockEncoder().encode(hf(":status", "204"))))
	if len(evs) != 2 || evs[0].Type != events.EventHTTPReq || evs[1].Type != events.EventHTTPResp || evs[1].Target != "GET /lost" {
		t.Fatalf("events = %+v, want the request and then its response", evs)
	}
}

func TestARequestItsServerNeverAnsweredInHTTP2IsNotReported(t *testing.T) {
	now := time.Unix(1000, 0)
	for name, end := range map[string]func(*Decoder) []*events.Event{
		"closed": func(d *Decoder) []*events.Event { return d.Evict(4) },
		"idle": func(d *Decoder) []*events.Event {
			now = now.Add(d.ttl + time.Second)
			return d.Sweep()
		},
		"stream reused": func(d *Decoder) []*events.Event {
			return d.Ingest(unconfirmedRec(4, 1, 1, newBlockEncoder().encode(reqFields("GET", "/again")...)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := New()
			d.nowFn = func() time.Time { return now }
			d.Ingest(unconfirmedRec(4, 0, 1, newBlockEncoder().encode(reqFields("GET", "/forged")...)))
			if evs := end(d); len(evs) != 0 {
				t.Fatalf("released %+v", evs[0])
			}
			if got := d.Stats().Unconfirmed; got != 1 {
				t.Fatalf("Unconfirmed = %d, want 1", got)
			}
		})
	}
}

func TestUnconfirmedRequestsAreChargedToTheStreamBudget(t *testing.T) {
	d := New()
	d.Ingest(unconfirmedRec(5, 0, 1, newBlockEncoder().encode(reqFields("GET", "/"+strings.Repeat("p", 500))...)))
	req := d.streams[streamKey{conn: 5, stream: 1}]
	if d.streamBytes < pendingReqOverhead+heldEventOverhead+1000 || d.streamBytes != req.cost {
		t.Fatalf("charged %d bytes for a request and its waiting event", d.streamBytes)
	}
	d.Ingest(confirmRec(5))
	if d.streamBytes != req.retainedCost() || d.streamBytes >= pendingReqOverhead+heldEventOverhead+1000 {
		t.Fatalf("a released event stayed charged: %d bytes", d.streamBytes)
	}
	d.maxStreamBytes = pendingReqOverhead
	enc := newBlockEncoder()
	for i := uint32(0); i < 50; i++ {
		d.Ingest(unconfirmedRec(6, i, 2*i+1, enc.encode(reqFields("GET", "/flood")...)))
	}
	if d.streamBytes > d.maxStreamBytes {
		t.Fatalf("a flood of unconfirmed requests holds %d bytes, over the budget %d", d.streamBytes, d.maxStreamBytes)
	}
}

func TestAnUnconfirmedRequestWithoutAStreamIsCounted(t *testing.T) {
	d := New()
	if evs := d.Ingest(unconfirmedRec(7, 0, 0, newBlockEncoder().encode(reqFields("GET", "/zero")...))); len(evs) != 0 {
		t.Fatal("a request on stream 0 was reported")
	}
	if got := d.Stats().Unconfirmed; got != 1 {
		t.Fatalf("Unconfirmed = %d, want 1", got)
	}
}

func TestAPushPromiseFeedsTheHeaderTableWithoutBeingARequest(t *testing.T) {
	d := New()
	enc := newBlockEncoder()
	singleEvent(t, d.Ingest(rec(8, DirEgress, 0, 1, newBlockEncoder().encode(reqFields("GET", "/page")...))))
	push := rec(8, DirIngress, 0, 1, enc.encode(reqFields("GET", "/style.css", hf("grpc-status", "5"))...))
	push.Kind = kindPushPromise
	if evs := d.Ingest(push); len(evs) != 0 {
		t.Fatalf("a PUSH_PROMISE was reported as %+v", evs[0])
	}
	ev := singleEvent(t, d.Ingest(rec(8, DirIngress, 1, 1, enc.encode(hf(":status", "200"), hf("grpc-status", "5")))))
	if ev.Target != "GET /page" || !strings.Contains(ev.Details, "grpc-status: 5") {
		t.Fatalf("response target=%q details=%q, want fields indexed by the push resolved", ev.Target, ev.Details)
	}
	if st := d.Stats(); st.PartialBlocks != 0 || st.RoleConflicts != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestParseRecordCarriesTheKind(t *testing.T) {
	buf := make([]byte, recordHeaderSize)
	buf[41] = kindConfirm
	if r, ok := ParseRecord(buf); !ok || r.Kind != kindConfirm {
		t.Fatalf("record = %+v, %v", r, ok)
	}
}

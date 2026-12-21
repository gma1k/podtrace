package h2decode

import "testing"

func TestAStatusThatIsNotThreeDigitsCannotForgeAGRPCResponse(t *testing.T) {
	for _, status := range []string{"grpc-status: 0", "20", "2000", "2x0", "", " 200"} {
		d := New()
		be, ibe := newBlockEncoder(), newBlockEncoder()
		d.Ingest(rec(110, DirEgress, 0, 1, be.encode(reqFields("GET", "/")...)))
		if evs := d.Ingest(rec(110, DirIngress, 0, 1, ibe.encode(hf(":status", status)))); len(evs) != 0 {
			t.Fatalf(":status %q made a response event %+v", status, evs[0])
		}
		d2 := New()
		if evs := d2.Ingest(rec(111, DirIngress, 0, 1, newBlockEncoder().encode(hf(":status", status)))); len(evs) != 0 {
			t.Fatalf("uncorrelated :status %q made %d events", status, len(evs))
		}
	}
}

func TestAThreeDigitStatusIsKept(t *testing.T) {
	d := New()
	be, ibe := newBlockEncoder(), newBlockEncoder()
	d.Ingest(rec(112, DirEgress, 0, 1, be.encode(reqFields("GET", "/")...)))
	ev := singleEvent(t, d.Ingest(rec(112, DirIngress, 0, 1, ibe.encode(hf(":status", "502")))))
	if ev.Details != "502" || ev.Error != 502 || IsGRPCResponse(ev) {
		t.Fatalf("details = %q error = %d", ev.Details, ev.Error)
	}
}

func TestValidStatus(t *testing.T) {
	for v, want := range map[string]bool{"200": true, "999": true, "000": true, "20": false, "2000": false, "20a": false, "/00": false, ":00": false} {
		if got := validStatus(v); got != want {
			t.Errorf("validStatus(%q) = %v, want %v", v, got, want)
		}
	}
}

package h2decode

import (
	"strings"
	"testing"
)

func TestALaterTraceparentVersionWithLongExtraFieldsKeepsItsContext(t *testing.T) {
	d := New()
	be := newBlockEncoder()
	future := "01" + strings.TrimPrefix(roundTripTraceParent, "00") + "-" + strings.Repeat("x", 100)
	ev := singleEvent(t, d.Ingest(rec(104, DirIngress, 0, 1, be.encode(reqFields("GET", "/", hf("traceparent", future))...))))
	assertTraceParentRecoverable(t, ev.Details)
}

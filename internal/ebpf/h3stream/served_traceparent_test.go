package h3stream

import (
	"testing"

	"github.com/gma1k/podtrace/internal/ebpf/h3decode"
)

func TestTheRequestsTraceparentWinsOverTheOneItsServerAnswersWith(t *testing.T) {
	const caller = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	const server = "00-cccccccccccccccccccccccccccccccc-dddddddddddddddd-01"
	for _, tt := range []struct {
		name  string
		flags uint8
		sec   Section
		want  string
	}{
		{"response-only record", h3decode.FlagResponseOnly, Section{Method: "GET", Traceparent: caller}, caller},
		{"request without a context", h3decode.FlagResponseOnly, Section{Method: "GET"}, server},
		{"client record", 0, Section{Method: "GET", Traceparent: caller}, server},
		{"section of a response", h3decode.FlagResponseOnly, Section{Status: 200, Traceparent: caller}, server},
	} {
		t.Run(tt.name, func(t *testing.T) {
			txn := &h3decode.Txn{Flags: tt.flags, Traceparent: server}
			EnrichTxn(txn, tt.sec)
			if txn.Traceparent != tt.want {
				t.Fatalf("traceparent = %q, want %q", txn.Traceparent, tt.want)
			}
		})
	}
}

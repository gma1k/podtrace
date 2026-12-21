package tracer

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/dns"
)

const kernelDNSPayloadMax = 512

func aaaaResponse(answers int, payloadMax int) []byte {
	msg := []byte{0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}
	msg = append(msg, 1, 'a', 0, 0, dns.TypeAAAA, 0, 1)
	n := 0
	for n < answers {
		rr := []byte{0xc0, 12, 0, dns.TypeAAAA, 0, 1, 0, 0, 0, 60, 0, 16}
		ip := []byte{0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, byte(n >> 8), byte(n)}
		if payloadMax > 0 && len(msg)+len(rr)+len(ip) > payloadMax {
			break
		}
		msg = append(msg, rr...)
		msg = append(msg, ip...)
		n++
	}
	binary.BigEndian.PutUint16(msg[6:8], uint16(n))
	return msg
}

func TestAFullKernelDNSPayloadKeepsEveryAnswerInASmallDetailsField(t *testing.T) {
	payload := aaaaResponse(1<<10, kernelDNSPayloadMax)
	answers := int(binary.BigEndian.Uint16(payload[6:8]))
	rec := dns.Record{QueryName: "a", Msg: dns.Parse(payload)}

	e := buildDNSEventFromRecord(rec, rec.Answers())
	if got := strings.Count(e.Details, ", ") + 1; got != answers {
		t.Fatalf("Details has %d addresses, want all %d answers", got, answers)
	}
	if len(e.Details) > 1024 {
		t.Fatalf("Details is %d bytes for a %d-byte payload", len(e.Details), kernelDNSPayloadMax)
	}
}

func TestAnOversizedDNSPayloadStillYieldsABoundedDetailsField(t *testing.T) {
	rec := dns.Record{QueryName: "a", Msg: dns.Parse(aaaaResponse(1<<12, 0))}

	e := buildDNSEventFromRecord(rec, rec.Answers())
	if got := strings.Count(e.Details, ", ") + 1; got != 64 {
		t.Fatalf("Details has %d addresses, want the parser's cap of 64", got)
	}
	if len(e.Details) > 64*len("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff, ") {
		t.Fatalf("Details is %d bytes", len(e.Details))
	}
}

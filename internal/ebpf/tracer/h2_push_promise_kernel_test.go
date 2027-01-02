//go:build bpf_loadtest && linux

package tracer

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

func TestKernelAPushPromiseKeepsLaterResponsesDecodable(t *testing.T) {
	c := startPipelineTracer(t)
	path := fmt.Sprintf("/pushed-page-%d", time.Now().UnixNano())
	inserts := "\x40\x0bgrpc-status\x015"
	promise := "\x00\x00\x00\x02\x82\x86\x04\x0a/style.css"
	converse(t, func(c net.Conn) {
		say(c, h2ClientPreface+h2Settings()+h2Get(1, path))
		hear(c)
		hear(c)
	}, func(c net.Conn) {
		hear(c)
		say(c, h2Settings()+
			h2Frame(5, 0x8, 1, "\x03"+promise+"\x00\x00\x00")+h2Frame(9, 0x4, 1, inserts))
		say(c, h2Frame(1, 0x5, 1, "\x88\xbe"))
	})
	time.Sleep(500 * time.Millisecond)

	answers, pushes := 0, 0
	for drained := false; !drained; {
		select {
		case ev := <-c.ch:
			if strings.Contains(ev.Target, "/style.css") {
				pushes++
			}
			if ev.Type == events.EventHTTPResp && strings.Contains(ev.Target, path) && strings.Contains(ev.Details, "grpc-status: 5") {
				answers++
			}
		default:
			drained = true
		}
	}
	if answers != 2 {
		t.Errorf("%d responses resolved the field the push put in the header table, want one per side", answers)
	}
	if pushes != 0 {
		t.Errorf("%d events for a promised request nobody sent", pushes)
	}
}

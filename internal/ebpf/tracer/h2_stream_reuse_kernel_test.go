//go:build bpf_loadtest && linux

package tracer

import (
	"net"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

func TestKernelAnUnansweredH2RequestDoesNotAgeTheNextConnection(t *testing.T) {
	const (
		conversations = 60
		pause         = time.Second
	)
	log := stampedTrace(t, true)
	request := func(c net.Conn) { _, _ = c.Write([]byte(h2ClientPreface + h2Settings() + h2Get(1, "/"))) }
	for range conversations {
		converse(t, func(c net.Conn) { request(c); hear(c) }, func(c net.Conn) { hear(c) })
	}
	time.Sleep(pause)
	for range conversations {
		converse(t, func(c net.Conn) { request(c); hear(c) }, func(c net.Conn) {
			hear(c)
			_, _ = c.Write([]byte(h2Settings() + h2Frame(1, 0x5, 1, "\x88")))
		})
	}
	time.Sleep(500 * time.Millisecond)

	finished := 0
	for _, ev := range log.events() {
		if ev.Type != events.EventRequestDone {
			continue
		}
		finished++
		if latency := time.Duration(ev.LatencyNS); latency > pause/2 {
			t.Errorf("a request answered at once took %v: it was timed from a request of an earlier connection", latency)
		}
	}
	if finished != conversations {
		t.Errorf("%d requests finished, want the %d answered ones", finished, conversations)
	}
}

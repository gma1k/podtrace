//go:build bpf_loadtest && linux

package tracer

import (
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

const h2ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

func h2Frame(kind, flags byte, stream uint32, payload string) string {
	return string([]byte{
		byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload)), kind, flags,
		byte(stream >> 24), byte(stream >> 16), byte(stream >> 8), byte(stream),
	}) + payload
}

func h2Settings() string { return h2Frame(4, 0, 0, "\x00\x03\x00\x00\x00\x64") }

func h2Get(stream uint32, path string) string {
	return h2Frame(1, 0x5, stream, "\x82\x86\x04"+string([]byte{byte(len(path))})+path)
}

func converse(t *testing.T, client, server func(net.Conn)) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lis.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := lis.Accept()
		if err != nil {
			return
		}
		server(c)
		_ = c.Close()
	}()
	c, err := net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client(c)
	<-done
	_ = c.Close()
}

func say(c net.Conn, parts ...string) {
	for _, p := range parts {
		_, _ = c.Write([]byte(p))
		time.Sleep(20 * time.Millisecond)
	}
}

func hear(c net.Conn) string {
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	n, _ := c.Read(buf)
	return string(buf[:n])
}

func TestKernelH2RequestsAreReportedOnlyOnceTheServerSpeaksH2(t *testing.T) {
	c := startPipelineTracer(t)
	stamp := fmt.Sprint(time.Now().UnixNano())
	path := func(name string) string { return "/" + name + "-" + stamp }
	badRequest := "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

	refused, silent, reflected, echoed := path("refused"), path("silent"), path("reflected"), path("echoed")
	prior, early, upgraded := path("prior"), path("early"), path("upgraded")

	converse(t, func(c net.Conn) {
		say(c, h2ClientPreface+h2Settings()+h2Get(1, refused))
		hear(c)
	}, func(c net.Conn) {
		hear(c)
		say(c, badRequest)
	})
	converse(t, func(c net.Conn) {
		say(c, h2ClientPreface, h2Get(1, silent))
		hear(c)
	}, func(c net.Conn) {
		hear(c)
		hear(c)
	})
	converse(t, func(c net.Conn) {
		say(c, h2ClientPreface+h2Settings()+h2Get(1, reflected))
		_, _ = io.Copy(io.Discard, c)
	}, func(c net.Conn) {
		hear(c)
		say(c, badRequest, h2Settings())
	})
	converse(t, func(c net.Conn) {
		say(c, "POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 500\r\n\r\n")
		hear(c)
		say(c, h2ClientPreface+h2Settings()+h2Get(1, echoed))
		hear(c)
		say(c, h2Settings())
		hear(c)
	}, func(c net.Conn) {
		hear(c)
		say(c, "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n")
		say(c, hear(c))
		say(c, hear(c))
	})
	converse(t, func(c net.Conn) {
		say(c, h2ClientPreface+h2Settings()+h2Get(1, prior))
		hear(c)
	}, func(c net.Conn) {
		hear(c)
		say(c, h2Settings())
	})
	converse(t, func(c net.Conn) {
		hear(c)
		say(c, h2ClientPreface+h2Settings()+h2Get(1, early))
	}, func(c net.Conn) {
		say(c, h2Settings())
		hear(c)
		time.Sleep(50 * time.Millisecond)
	})
	converse(t, func(c net.Conn) {
		say(c, "GET /before HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n")
		hear(c)
		say(c, h2ClientPreface+h2Settings()+h2Get(3, upgraded))
		hear(c)
	}, func(c net.Conn) {
		hear(c)
		say(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n", h2Settings())
		hear(c)
		say(c, h2Frame(4, 1, 0, ""))
	})
	time.Sleep(500 * time.Millisecond)

	served := map[string]int{}
	sent := map[string]int{}
	for drained := false; !drained; {
		select {
		case ev := <-c.ch:
			if ev.Type != events.EventHTTPReq || !strings.Contains(ev.Target, stamp) {
				continue
			}
			p := ev.Target[strings.Index(ev.Target, "/"):]
			if ev.HTTPRole() == events.HTTPRoleServer {
				served[p]++
			} else {
				sent[p]++
			}
		default:
			drained = true
		}
	}
	for _, p := range []string{refused, silent, reflected, echoed} {
		if served[p] != 0 {
			t.Errorf("%s: %d served requests reported for a server that never spoke HTTP/2", p, served[p])
		}
	}
	if sent[echoed] != 0 {
		t.Errorf("%s: an HTTP/1 body was reported as %d sent HTTP/2 requests", echoed, sent[echoed])
	}
	for _, p := range []string{prior, early, upgraded} {
		if served[p] != 1 || sent[p] != 1 {
			t.Errorf("%s: %d served and %d sent requests, want one of each", p, served[p], sent[p])
		}
	}
}

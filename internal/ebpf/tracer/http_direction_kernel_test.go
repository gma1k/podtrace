//go:build bpf_loadtest && linux

package tracer

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"

	"github.com/gma1k/podtrace/internal/events"
)

func serveSplitBodyRequest(t *testing.T, path, body string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lis.Close() }()
	done := make(chan error, 1)
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = conn.Close() }()
		head := make([]byte, 512)
		if _, err := conn.Read(head); err != nil {
			done <- err
			return
		}
		if _, err := io.ReadFull(conn, make([]byte, len(body))); err != nil {
			done <- err
			return
		}
		_, err = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
		done <- err
	}()

	client, err := net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	if _, err := fmt.Fprintf(client, "POST %s HTTP/1.1\r\nHost: direction.test\r\nContent-Length: %d\r\n\r\n", path, len(body)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := client.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = client.Read(make([]byte, 128))
}

func TestKernelRequestBodyCannotForgeTheResponseOrTheEndpoint(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("cannot raise memlock: %v", err)
	}
	tr, err := NewTracer()
	if err != nil {
		t.Skipf("cannot load the podtrace object here: %v", err)
	}
	t.Cleanup(func() { _ = tr.Stop() })
	tr.attachGlobalProtocolProbesOnce()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan *events.Event, 1<<14)
	if err := tr.Start(ctx, ch); err != nil {
		t.Fatalf("Start: %v", err)
	}

	stamp := time.Now().UnixNano()
	forgedStatus := fmt.Sprintf("/forged-status-%d", stamp)
	forgedPath := fmt.Sprintf("/forged-path-%d", stamp)
	evil := fmt.Sprintf("/evil-%d", stamp)
	serveSplitBodyRequest(t, forgedStatus, "HTTP/1.1 503 Service Unavailable\r\n\r\n")
	serveSplitBodyRequest(t, forgedPath, "GET "+evil+" HTTP/1.1\r\nHost: x\r\n\r\n")
	time.Sleep(time.Second)

	okResponses := map[string]int{}
	for drained := false; !drained; {
		select {
		case ev := <-ch:
			if strings.Contains(ev.Target, evil) {
				t.Errorf("a request body was reported as request %q (%v)", ev.Target, ev.Type)
			}
			if ev.Type != events.EventHTTPResp {
				continue
			}
			for _, p := range []string{forgedStatus, forgedPath} {
				if !strings.Contains(ev.Target, p) {
					continue
				}
				if ev.Error != 0 || ev.Details != "200" {
					t.Errorf("%s: response status %q error %d, want the real 200", p, ev.Details, ev.Error)
				} else {
					okResponses[p]++
				}
			}
		default:
			drained = true
		}
	}
	for _, p := range []string{forgedStatus, forgedPath} {
		if okResponses[p] == 0 {
			t.Errorf("%s: the real 200 response was not paired with its request", p)
		}
	}
}

func serveKeepAliveWithUnparsedFirstResponse(t *testing.T, first, second string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lis.Close() }()
	done := make(chan error, 1)
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 512)
		for i, reply := range []string{
			"HTTP/1.1 2xx Odd\r\nContent-Length: 0\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
		} {
			if _, err := conn.Read(buf); err != nil {
				done <- fmt.Errorf("read %d: %w", i, err)
				return
			}
			if _, err := conn.Write([]byte(reply)); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()

	client, err := net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	reply := make([]byte, 256)
	for _, path := range []string{first, second} {
		if _, err := fmt.Fprintf(client, "GET %s HTTP/1.1\r\nHost: keepalive.test\r\n\r\n", path); err != nil {
			t.Fatal(err)
		}
		_ = client.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := client.Read(reply); err != nil {
			t.Fatal(err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestKernelAnUnparsedResponseDoesNotHoldTheConnection(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("cannot raise memlock: %v", err)
	}
	tr, err := NewTracer()
	if err != nil {
		t.Skipf("cannot load the podtrace object here: %v", err)
	}
	t.Cleanup(func() { _ = tr.Stop() })
	tr.attachGlobalProtocolProbesOnce()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan *events.Event, 1<<14)
	if err := tr.Start(ctx, ch); err != nil {
		t.Fatalf("Start: %v", err)
	}

	stamp := time.Now().UnixNano()
	first := fmt.Sprintf("/first-%d", stamp)
	second := fmt.Sprintf("/second-%d", stamp)
	serveKeepAliveWithUnparsedFirstResponse(t, first, second)
	time.Sleep(time.Second)

	var requests, responses int
	for drained := false; !drained; {
		select {
		case ev := <-ch:
			if !strings.Contains(ev.Target, second) {
				continue
			}
			switch ev.Type {
			case events.EventHTTPReq:
				requests++
			case events.EventHTTPResp:
				responses++
			}
		default:
			drained = true
		}
	}
	if requests == 0 || responses == 0 {
		t.Fatalf("second request on the connection: %d request and %d response events; "+
			"the unparsed first response must not hold the connection", requests, responses)
	}
}

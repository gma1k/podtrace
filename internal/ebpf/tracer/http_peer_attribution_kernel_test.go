//go:build bpf_loadtest && linux

package tracer

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"

	"github.com/gma1k/podtrace/internal/ebpf/probes"
	"github.com/gma1k/podtrace/internal/events"
)

func serveTwoConnectionsOnOneThread(t *testing.T, pathA, pathB string) (clientA, clientB uint16) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lis.Close() }()

	connA, err := net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connA.Close() }()
	serverA, err := lis.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = serverA.Close() }()
	connB, err := net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connB.Close() }()
	serverB, err := lis.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = serverB.Close() }()

	if _, err := fmt.Fprintf(connA, "GET %s HTTP/1.1\r\nHost: peer.test\r\n\r\n", pathA); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(connB, "GET %s HTTP/1.1\r\nHost: peer.test\r\n\r\n", pathB); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)

	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		buf := make([]byte, 512)
		for _, c := range []net.Conn{serverA, serverB} {
			if _, err := c.Read(buf); err != nil {
				done <- err
				return
			}
			if _, err := c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, c := range []net.Conn{connA, connB} {
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		_, _ = c.Read(make([]byte, 128))
	}
	return uint16(connA.LocalAddr().(*net.TCPAddr).Port), uint16(connB.LocalAddr().(*net.TCPAddr).Port)
}

func TestKernelAServedRequestCarriesThePeerOfItsOwnConnection(t *testing.T) {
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
	pathA := fmt.Sprintf("/peer-a-%d", stamp)
	pathB := fmt.Sprintf("/peer-b-%d", stamp)
	clientA, clientB := serveTwoConnectionsOnOneThread(t, pathA, pathB)
	time.Sleep(time.Second)

	want := map[string]uint16{pathA: clientA, pathB: clientB}
	seen := map[string]bool{}
	for drained := false; !drained; {
		select {
		case ev := <-ch:
			if ev.Type != events.EventHTTPReq || ev.HTTPRole() != events.HTTPRoleServer {
				continue
			}
			for path, port := range want {
				if !strings.Contains(ev.Target, path) {
					continue
				}
				seen[path] = true
				if ev.PeerDstPort != port {
					t.Errorf("%s: served request peer port %d, want its own client port %d (other client %d)",
						path, ev.PeerDstPort, port, want[otherPath(path, pathA, pathB)])
				}
			}
		default:
			drained = true
		}
	}
	for path := range want {
		if !seen[path] {
			t.Errorf("%s: no served request event", path)
		}
	}
}

func otherPath(path, a, b string) string {
	if path == a {
		return b
	}
	return a
}

func dialBothThenRequestOnOneThread(t *testing.T, addrA, addrB, pathA, pathB string) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		cfg := &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS13}
		connA, err := tls.Dial("tcp", addrA, cfg)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = connA.Close() }()
		connB, err := tls.Dial("tcp", addrB, cfg)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = connB.Close() }()
		for _, r := range []struct {
			c    *tls.Conn
			path string
		}{{connA, pathA}, {connB, pathB}} {
			if _, err := fmt.Fprintf(r.c, "GET %s HTTP/1.1\r\nHost: tls-peer.test\r\n\r\n", r.path); err != nil {
				done <- err
				return
			}
		}
		for _, c := range []*tls.Conn{connA, connB} {
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := c.Read(make([]byte, 512)); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestKernelATLSRequestCarriesThePeerOfItsOwnConnection(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("cannot raise memlock: %v", err)
	}
	tr, err := NewTracer()
	if err != nil {
		t.Skipf("cannot load the podtrace object here: %v", err)
	}
	t.Cleanup(func() { _ = tr.Stop() })
	tr.attachGlobalProtocolProbesOnce()
	links := probes.AttachGoTLSProbes(tr.collection, uint32(os.Getpid()))
	t.Cleanup(func() {
		for _, l := range links {
			_ = l.Close()
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan *events.Event, 1<<14)
	if err := tr.Start(ctx, ch); err != nil {
		t.Fatalf("Start: %v", err)
	}

	addrA, addrB := tlsServer(t), tlsServer(t)
	stamp := time.Now().UnixNano()
	pathA := fmt.Sprintf("/tls-peer-a-%d", stamp)
	pathB := fmt.Sprintf("/tls-peer-b-%d", stamp)
	dialBothThenRequestOnOneThread(t, addrA, addrB, pathA, pathB)
	time.Sleep(time.Second)

	want := map[string]uint16{pathA: uint16(addrPort(t, addrA)), pathB: uint16(addrPort(t, addrB))}
	seen := map[string]bool{}
	for drained := false; !drained; {
		select {
		case ev := <-ch:
			if ev.Type != events.EventHTTPReq || ev.HTTPRole() != events.HTTPRoleClient {
				continue
			}
			for path, port := range want {
				if !strings.Contains(ev.Target, path) {
					continue
				}
				seen[path] = true
				if ev.PeerDstPort != port {
					t.Errorf("%s: TLS client request peer port %d, want its own server port %d", path, ev.PeerDstPort, port)
				}
			}
		default:
			drained = true
		}
	}
	for path := range want {
		if !seen[path] {
			t.Errorf("%s: no TLS client request event (%d Go TLS links)", path, len(links))
		}
	}
}

func addrPort(t *testing.T, addr string) int {
	t.Helper()
	tcp, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return tcp.Port
}

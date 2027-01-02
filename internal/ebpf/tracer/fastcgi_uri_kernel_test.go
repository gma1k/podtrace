//go:build bpf_loadtest && linux

package tracer

import (
	"net"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

func fastCGIPair(name, value string) string {
	n := len(value)
	if n < 128 {
		return string([]byte{byte(len(name)), byte(n)}) + name + value
	}
	return string([]byte{byte(len(name)), byte(n>>24) | 0x80, byte(n >> 16), byte(n >> 8), byte(n)}) + name + value
}

func fastCGIRecord(kind byte, content string) string {
	return string([]byte{1, kind, 0, 1, byte(len(content) >> 8), byte(len(content)), 0, 0}) + content
}

func TestKernelFastCGIRequestsNameTheURITheServerSent(t *testing.T) {
	c := startPipelineTracer(t)
	long := "/long/" + strings.Repeat("x", 300-len("/long/"))
	lis, err := net.Listen("unix", filepath.Join(t.TempDir(), "fpm.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	send := func(params string) {
		t.Helper()
		conn, err := net.Dial("unix", lis.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		peer, err := lis.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = peer.Close() }()
		say(conn, fastCGIRecord(1, "\x00\x01\x00\x00\x00\x00\x00\x00")+fastCGIRecord(4, params))
		hear(peer)
	}
	send(fastCGIPair("REQUEST_URI", long) + fastCGIPair("REQUEST_METHOD", "GET"))
	send(fastCGIPair("QUERY_STRING", "REQUEST_URI/forged") + fastCGIPair("REQUEST_METHOD", "POST") + fastCGIPair("REQUEST_URI", "/real"))
	send(fastCGIPair("QUERY_STRING", "REQUEST_METHOD") + fastCGIPair("REQUEST_METHOD", "GET") +
		fastCGIPair("SCRIPT_NAME", long) + fastCGIPair("CONTENT_TYPE", "") + fastCGIPair("REQUEST_URI", "/after/a/long/script/name"))
	time.Sleep(500 * time.Millisecond)

	var targets []string
	for drained := false; !drained; {
		select {
		case ev := <-c.ch:
			if ev.Type == events.EventFastCGIReq {
				targets = append(targets, ev.Target)
			}
		default:
			drained = true
		}
	}
	if len(targets) != 3 {
		t.Fatalf("FastCGI requests = %q, want 3", targets)
	}
	if !strings.HasPrefix(long, targets[0]) || len(targets[0]) < 80 {
		t.Errorf("a 300-byte URI was cut to %q (%d bytes), shorter than an event holds", targets[0], len(targets[0]))
	}
	if targets[1] != "/real" {
		t.Errorf("URI = %q, want /real and not text from the query string", targets[1])
	}
	if targets[2] != "/after/a/long/script/name" {
		t.Errorf("URI = %q, want the one sent after a 300-byte script name", targets[2])
	}
}

func onItsOwnThread(work func()) {
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		work()
		close(done)
	}()
	<-done
}

func TestKernelAFastCGIResponsePairsWithTheRequestOfItsConnection(t *testing.T) {
	c := startPipelineTracer(t)
	lis, err := net.Listen("unix", filepath.Join(t.TempDir(), "fpm.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	const connections = 6
	var peers []net.Conn
	for i := 0; i < connections; i++ {
		conn, err := net.Dial("unix", lis.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		peer, err := lis.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = peer.Close() })
		peers = append(peers, peer)
		params := fastCGIPair("REQUEST_METHOD", "GET") + fastCGIPair("REQUEST_URI", "/conn/"+strconv.Itoa(i))
		say(conn, fastCGIRecord(1, "\x00\x01\x00\x00\x00\x00\x00\x00")+fastCGIRecord(4, params))
	}
	onItsOwnThread(func() {
		for _, peer := range peers {
			hear(peer)
		}
	})
	for i := len(peers) - 1; i >= 0; i-- {
		onItsOwnThread(func() {
			say(peers[i], fastCGIRecord(3, string([]byte{0, 0, 0, byte(i), 0, 0, 0, 0})))
		})
	}
	time.Sleep(500 * time.Millisecond)

	answered := map[string]int32{}
	for drained := false; !drained; {
		select {
		case ev := <-c.ch:
			if ev.Type == events.EventFastCGIResp {
				answered[ev.Target] = ev.Error
			}
		default:
			drained = true
		}
	}
	if len(answered) != connections {
		t.Fatalf("responses = %v, want one for each of the %d connections", answered, connections)
	}
	for i := range peers {
		if got := answered["/conn/"+strconv.Itoa(i)]; got != int32(i) {
			t.Errorf("/conn/%d ended with status %d, the status of another connection", i, got)
		}
	}
}

//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/ebpf/probes"
	"github.com/gma1k/podtrace/internal/events"
)

const stubQuicheLibrary = `
#define CALL __attribute__((noinline, visibility("default")))
#define BODY(n) __asm__ volatile("" : : "i"(n) : "memory")
CALL long quiche_h3_send_request(void *h3, void *q, const void *h, unsigned long n, int fin, long stream) { BODY(1); return stream; }
CALL int quiche_h3_send_response(void *h3, void *q, unsigned long stream, const void *h, unsigned long n, int fin) { BODY(2); return 0; }
CALL long quiche_h3_conn_poll(void *h3, void *q, void **ev, long stream) { BODY(3); return stream; }
CALL void quiche_h3_conn_free(void *h3) { BODY(4); }
`

const stubQuicheDriver = `
import ctypes, sys
class Header(ctypes.Structure):
    _fields_ = [("name", ctypes.c_char_p), ("name_len", ctypes.c_ulong), ("value", ctypes.c_char_p), ("value_len", ctypes.c_ulong)]
lib = ctypes.CDLL(sys.argv[1])
lib.quiche_h3_send_request.restype = lib.quiche_h3_conn_poll.restype = ctypes.c_long
U, L = ctypes.c_ulong, ctypes.c_long
conn, quic = ctypes.create_string_buffer(64), ctypes.create_string_buffer(64)
def headers(*pairs):
    return (Header * len(pairs))(*[Header(n, len(n), v, len(v)) for n, v in pairs])
def request(path, stream):
    h = headers((b":method", b"GET"), (b":path", path))
    lib.quiche_h3_send_request(conn, quic, h, U(2), 1, L(stream))
def poll(stream):
    lib.quiche_h3_conn_poll(conn, quic, None, L(stream))
print("ready", flush=True)
sys.stdin.readline()
request(b"/answered", 0); poll(0)
request(b"/abandoned", 4)
lib.quiche_h3_conn_free(conn)
poll(4)
lib.quiche_h3_send_response(conn, quic, U(4), headers((b":status", b"200")), U(1), 1)
lib.quiche_h3_conn_free(conn)
request(b"/after-reuse", 0); poll(0)
`

func TestKernelAReusedQuicheConnectionAddressStartsClean(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler here")
	}
	tr, python := handshakeTracer(t)
	if tr.collection.Programs["uprobe_quiche_h3_conn_poll"] == nil {
		t.Skip("this kernel runs no HTTP/3 adapter programs")
	}
	dir := t.TempDir()
	src, lib := filepath.Join(dir, "stub.c"), filepath.Join(dir, "libquiche.so")
	if err := os.WriteFile(src, []byte(stubQuicheLibrary), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-O1", "-shared", "-fPIC", "-o", lib, src).CombinedOutput(); err != nil {
		t.Fatalf("build the stub library: %v %s", err, out)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ch := make(chan *events.Event, 1<<14)
	if err := tr.Start(ctx, ch); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(python, "-I", "-c", stubQuicheDriver, lib)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if !bufio.NewScanner(out).Scan() {
		t.Fatal("the quiche driver stopped")
	}
	links := probes.AttachQuicheProbes(tr.collection, uint32(cmd.Process.Pid), probes.NewAttachedFiles())
	t.Cleanup(func() {
		for _, l := range links {
			_ = l.Close()
		}
	})
	if len(links) == 0 {
		t.Fatal("no quiche probes attached")
	}
	if _, err := fmt.Fprintln(in, "go"); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)

	requests, served := map[string]int{}, 0
	for drained := false; !drained; {
		select {
		case ev := <-ch:
			if int(ev.PID) != cmd.Process.Pid {
				continue
			}
			switch ev.Type {
			case events.EventHTTPReq:
				requests[strings.TrimPrefix(ev.Target, "GET ")]++
			case events.EventHTTPResp:
				if ev.HTTPRole() == events.HTTPRoleServer {
					served++
				}
			}
		default:
			drained = true
		}
	}
	if requests["/abandoned"] != 0 {
		t.Error("a request of a freed connection was reported as answered by the next connection at its address")
	}
	if requests["/answered"] != 1 || requests["/after-reuse"] != 1 {
		t.Errorf("requests = %v, want /answered and /after-reuse once each", requests)
	}
	if served != 1 {
		t.Errorf("%d served responses on the reused connection, want 1", served)
	}
}

//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"context"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

const stubRustlsBorrowingDriver = `
import ctypes, socket, sys
class Chunk(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_ulong), ("unused", ctypes.c_ulong)]
class Reader(ctypes.Structure):
    _fields_ = [("plain", ctypes.c_void_p), ("base", ctypes.c_void_p), ("len", ctypes.c_ulong)]
lib = ctypes.CDLL(sys.argv[1])
class Result(ctypes.Structure):
    _fields_ = [("failed", ctypes.c_ulong), ("count", ctypes.c_ulong)]
lib.rustls_first_chunk.restype = Chunk
lib.rustls_write.restype = Result
slab = ctypes.create_string_buffer(4096 * 8)
base = (ctypes.addressof(slab) + 63) & ~63
keep = []
class Conn:
    def __init__(self, slot):
        self.sock = socket.create_connection((sys.argv[2], int(sys.argv[3])))
        self.plain = base + 2048 * slot
        self.writer = (ctypes.c_ulong * 2)(self.plain + 1024, 1)
        self.port = self.sock.getsockname()[1]
    def receive(self):
        self.sock.sendall(b"\x17\x03\x03\x00\x01x")
        self.sock.recv(4096)
    def borrow(self, data):
        buf = ctypes.create_string_buffer(data, len(data) + 1)
        keep.append(buf)
        self.reader = Reader(self.plain, ctypes.addressof(buf) if data else None, len(data))
        lib.rustls_first_chunk(ctypes.byref(self.reader))
    def consume(self, n):
        lib.rustls_consume(ctypes.byref(self.reader), ctypes.c_ulong(n))
    def answer(self):
        reply = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
        keep.append(reply)
        lib.rustls_write(self.writer, reply, ctypes.c_ulong(len(reply)))
        self.sock.sendall(b"\x17\x03\x03\x00\x01x")
    def report(self, path):
        print(path.decode(), self.port)
def request(path):
    return b"GET %s HTTP/1.1\r\nHost: rustls.test\r\n\r\n" % path
def serve(c, path):
    data = request(path)
    c.receive(); c.borrow(data); c.consume(len(data)); c.answer(); c.report(path)
a, b = Conn(0), Conn(1)
serve(a, b"/a-first")
serve(b, b"/b-first")
buffered = request(b"/a-buffered")
a.borrow(buffered); a.consume(len(buffered)); a.answer(); a.report(b"/a-buffered")
two = request(b"/a-part-one") + request(b"/a-part-two")
half = len(two) // 2
a.receive(); a.borrow(two); a.consume(half); a.answer(); a.report(b"/a-part-one")
a.borrow(two[half:]); a.consume(half); a.answer(); a.report(b"/a-part-two")
b.receive(); b.borrow(request(b"/not-consumed"))
b.borrow(b""); b.consume(0)
a.receive(); a.borrow(request(b"/other-connection")); b.consume(10)
a.borrow(request(b"/more-than-borrowed")); a.consume(100000)
serve(b, b"/b-last")
`

func TestKernelRustlsBorrowedReadsReportWhatTheServerTook(t *testing.T) {
	lib, addr := buildStubRustls(t), listenEcho(t)
	tr, python := handshakeTracer(t)
	tr.attachGlobalProtocolProbesOnce()
	attachStubRustls(t, tr, lib, 0)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ch := make(chan *events.Event, 1<<14)
	if err := tr.Start(ctx, ch); err != nil {
		t.Fatal(err)
	}
	hp := hostPort(addr)
	cmd := exec.Command(python, "-I", "-c", stubRustlsBorrowingDriver, lib, hp[0], hp[1])
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("driver: %v\n%s", err, out)
	}
	want := map[string]uint16{}
	for sc := bufio.NewScanner(strings.NewReader(string(out))); sc.Scan(); {
		f := strings.Fields(sc.Text())
		port, err := strconv.ParseUint(f[1], 10, 16)
		if err != nil {
			t.Fatal(err)
		}
		want[f[0]] = uint16(port)
	}
	time.Sleep(500 * time.Millisecond)

	got := map[string][]uint16{}
	for drained := false; !drained; {
		select {
		case ev := <-ch:
			if ev.Type == events.EventHTTPReq && int(ev.PID) == cmd.Process.Pid {
				path := strings.TrimPrefix(ev.Target, "GET ")
				got[path] = append(got[path], ev.PeerSrcPort)
			}
		default:
			drained = true
		}
	}
	for path, port := range want {
		if len(got[path]) != 1 || got[path][0] != port {
			t.Errorf("%s: reported on local ports %v, want once on %d", path, got[path], port)
		}
	}
	for path, ports := range got {
		if _, ok := want[path]; !ok {
			t.Errorf("%s: reported on %v, but the server never took those bytes", path, ports)
		}
	}
}

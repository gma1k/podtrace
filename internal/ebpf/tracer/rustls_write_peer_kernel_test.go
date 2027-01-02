//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"

	"github.com/gma1k/podtrace/internal/ebpf/probes"
	"github.com/gma1k/podtrace/internal/events"
)

const stubRustlsLibrary = `
struct result { unsigned long failed, count; };
#define CALL __attribute__((noinline, visibility("default"))) struct result
#define BODY(n) __asm__ volatile("" : : "i"(n) : "memory")
CALL rustls_write(void *w, const void *buf, unsigned long n) { BODY(1); return (struct result){0, n}; }
CALL rustls_write_vectored(void *w, const void *iov, unsigned long n, unsigned long total) { BODY(2); return (struct result){0, total}; }
CALL rustls_read(void *r, void *buf, unsigned long n) { BODY(3); return (struct result){0, n}; }
struct chunk { const void *base; unsigned long len, unused; };
struct reader { void *plain; const void *base; unsigned long len; };
__attribute__((noinline, visibility("default"))) struct chunk rustls_first_chunk(struct reader *r) { BODY(4); return (struct chunk){r->base, r->len, 0}; }
__attribute__((noinline, visibility("default"))) void rustls_consume(struct reader *r, unsigned long n) { BODY(5); }
`

const stubRustlsDriver = `
import ctypes, socket, sys
class Result(ctypes.Structure):
    _fields_ = [("failed", ctypes.c_ulong), ("count", ctypes.c_ulong)]
class IoSlice(ctypes.Structure):
    _fields_ = [("base", ctypes.c_char_p), ("len", ctypes.c_ulong)]
lib = ctypes.CDLL(sys.argv[1])
for f in (lib.rustls_write, lib.rustls_write_vectored, lib.rustls_read):
    f.restype = Result
slab = ctypes.create_string_buffer(4096 * 8)
base = (ctypes.addressof(slab) + 63) & ~63
keep = []
class Conn:
    def __init__(self, slot):
        self.sock = socket.create_connection((sys.argv[2], int(sys.argv[3])))
        self.ref = (ctypes.c_ulong * 2)(base + 2048 * slot, 1)
        self.port = self.sock.getsockname()[1]
    def write(self, path):
        req = b"GET %s HTTP/1.1\r\nHost: rustls.test\r\n\r\n" % path
        keep.append(req)
        lib.rustls_write(self.ref, req, ctypes.c_ulong(len(req)))
        print(path.decode(), self.port)
    def write_vectored(self, path):
        head, tail = b"GET %s HTTP/1.1\r\n" % path, b"Host: rustls.test\r\n\r\n"
        iov = (IoSlice * 2)(IoSlice(head, len(head)), IoSlice(tail, len(tail)))
        keep.append((head, tail, iov))
        lib.rustls_write_vectored(self.ref, iov, ctypes.c_ulong(2), ctypes.c_ulong(len(head) + len(tail)))
        print(path.decode(), self.port)
    def flush(self):
        self.sock.sendall(b"\x17\x03\x03\x00\x10" + b"x" * 16)
    def answer(self):
        self.sock.recv(4096)
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
        keep.append(resp)
        lib.rustls_read(self.ref, resp, ctypes.c_ulong(len(resp)))
    def exchange(self, path):
        self.write(path); self.flush(); self.answer()
a, b, c = Conn(0), Conn(1), Conn(2)
a.exchange(b"/a-bound")
b.exchange(b"/b-bound")
a.write(b"/a-unflushed")
b.write(b"/b-after"); b.flush(); b.answer()
a.flush(); a.answer()
a.write(b"/a-behind-backlog")
b.flush()
a.flush(); a.answer()
b.sock.recv(4096)
c.write(b"/c-unflushed")
b.exchange(b"/b-last")
a.write_vectored(b"/a-vectored"); a.flush(); a.answer()
a.sock.close()
d = Conn(0)
d.exchange(b"/d-reused-address")
e = Conn(3)
e.flush(); e.sock.recv(4096)
e.write(b"/e-first"); e.write(b"/e-pipelined"); e.flush()
print("done")
`

func buildStubRustls(t *testing.T) string {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler here")
	}
	dir := t.TempDir()
	src, lib := filepath.Join(dir, "stub.c"), filepath.Join(dir, "libstubrustls.so")
	if err := os.WriteFile(src, []byte(stubRustlsLibrary), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-O1", "-shared", "-fPIC", "-o", lib, src).CombinedOutput(); err != nil {
		t.Fatalf("build the stub library: %v %s", err, out)
	}
	return lib
}

func attachStubRustls(t *testing.T, tr *Tracer, lib string, readCookie uint64) {
	t.Helper()
	if tr.collection.Programs["uprobe_rustls_write"] == nil {
		t.Skip("this kernel runs no TLS plaintext programs")
	}
	exe, err := link.OpenExecutable(lib)
	if err != nil {
		t.Fatal(err)
	}
	attachLibraryProbe(t, tr, exe, "rustls_write", "uprobe_rustls_write", false)
	attachLibraryProbe(t, tr, exe, "rustls_write", "uretprobe_rustls_write", true)
	attachLibraryProbe(t, tr, exe, "rustls_write_vectored", "uprobe_rustls_write_vectored", false)
	attachLibraryProbe(t, tr, exe, "rustls_write_vectored", "uretprobe_rustls_write", true)
	single, multi := &link.UprobeOptions{Cookie: readCookie}, &link.UprobeMultiOptions{Cookies: []uint64{readCookie}}
	attach := func(symbol, program string, ret bool) {
		t.Helper()
		prog := tr.collection.Programs[program]
		var l link.Link
		var err error
		switch {
		case probes.UprobeMultiEnabled() && ret:
			l, err = exe.UretprobeMulti([]string{symbol}, prog, multi)
		case probes.UprobeMultiEnabled():
			l, err = exe.UprobeMulti([]string{symbol}, prog, multi)
		case ret:
			l, err = exe.Uretprobe(symbol, prog, single)
		default:
			l, err = exe.Uprobe(symbol, prog, single)
		}
		if err != nil {
			t.Fatalf("attach %s to %s: %v", program, symbol, err)
		}
		t.Cleanup(func() { _ = l.Close() })
	}
	attach("rustls_read", "uprobe_rustls_read", false)
	attach("rustls_read", "uretprobe_rustls_read", true)
	attach("rustls_first_chunk", "uprobe_rustls_first_chunk", false)
	attach("rustls_first_chunk", "uretprobe_rustls_first_chunk", true)
	attach("rustls_consume", "uprobe_rustls_consume", false)
}

func listenEcho(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if err != nil {
						_ = conn.Close()
						return
					}
					_, _ = conn.Write(buf[:n])
				}
			}()
		}
	}()
	return lis.Addr().String()
}

func TestKernelRustlsWritesKeepTheirOwnConnection(t *testing.T) {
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
	cmd := exec.Command(python, "-I", "-c", stubRustlsDriver, lib, hp[0], hp[1])
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("driver: %v\n%s", err, out)
	}
	want := map[string]uint16{}
	for sc := bufio.NewScanner(strings.NewReader(string(out))); sc.Scan(); {
		if f := strings.Fields(sc.Text()); len(f) == 2 {
			port, err := strconv.ParseUint(f[1], 10, 16)
			if err != nil {
				t.Fatal(err)
			}
			want[f[0]] = uint16(port)
		}
	}
	time.Sleep(500 * time.Millisecond)

	got := map[string]uint16{}
	for drained := false; !drained; {
		select {
		case ev := <-ch:
			if ev.Type == events.EventHTTPReq && int(ev.PID) == cmd.Process.Pid {
				got[strings.TrimPrefix(ev.Target, "GET ")] = ev.PeerSrcPort
			}
		default:
			drained = true
		}
	}
	for path, port := range want {
		p, reported := got[path]
		switch path {
		case "/c-unflushed":
			if reported {
				t.Errorf("%s: reported on local port %d, but no send ever showed which socket carries it (own port %d)", path, p, port)
			}
		case "/e-pipelined":
		default:
			if !reported || p != port {
				t.Errorf("%s: local port %d (reported %v), want %d", path, p, reported, port)
			}
		}
	}
}

const stubRustlsServerDriver = `
import ctypes, socket, sys
class Result(ctypes.Structure):
    _fields_ = [("failed", ctypes.c_ulong), ("count", ctypes.c_ulong)]
class IoSlice(ctypes.Structure):
    _fields_ = [("base", ctypes.c_char_p), ("len", ctypes.c_ulong)]
lib = ctypes.CDLL(sys.argv[1])
for f in (lib.rustls_write, lib.rustls_write_vectored, lib.rustls_read):
    f.restype = Result
slab = ctypes.create_string_buffer(4096 * 4)
base = (ctypes.addressof(slab) + 63) & ~63
def frame(kind, flags, stream, payload):
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload
def opening(path):
    return b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"") + frame(1, 5, 1, b"\x82\x86\x04" + bytes([len(path)]) + path)
def serve(slot, path, *reply):
    sock = socket.create_connection((sys.argv[2], int(sys.argv[3])))
    ref = (ctypes.c_ulong * 2)(base + 2048 * slot, 1)
    sock.sendall(b"\x17\x03\x03\x00\x01x")
    sock.recv(4096)
    data = opening(path)
    lib.rustls_read(ref, data, ctypes.c_ulong(len(data)))
    if reply:
        iov = (IoSlice * len(reply))(*[IoSlice(r, len(r)) for r in reply])
        lib.rustls_write_vectored(ref, iov, ctypes.c_ulong(len(reply)), ctypes.c_ulong(sum(map(len, reply))))
        sock.sendall(b"\x17\x03\x03\x00\x01x")
        sock.recv(4096)
    sock.close()
serve(0, b"/served", b"", frame(4, 0, 0, b""), frame(1, 5, 1, b"\x88"))
serve(1, b"/refused", b"HTTP/1.1 400 Bad Request\r\n\r\n", b"no")
serve(2, b"/unanswered")
`

func TestKernelRustlsServersConfirmHTTP2ThroughVectoredWrites(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cookie   uint64
		requests map[string]int
	}{
		{"writes probed", 0, map[string]int{"/served": 1}},
		{"writes out of sight", 1, map[string]int{"/served": 1, "/refused": 1, "/unanswered": 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lib, addr := buildStubRustls(t), listenEcho(t)
			tr, python := handshakeTracer(t)
			tr.attachGlobalProtocolProbesOnce()
			attachStubRustls(t, tr, lib, tc.cookie)
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			ch := make(chan *events.Event, 1<<14)
			if err := tr.Start(ctx, ch); err != nil {
				t.Fatal(err)
			}
			hp := hostPort(addr)
			cmd := exec.Command(python, "-I", "-c", stubRustlsServerDriver, lib, hp[0], hp[1])
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("driver: %v\n%s", err, out)
			}
			time.Sleep(500 * time.Millisecond)
			requests, answered := map[string]int{}, 0
			for drained := false; !drained; {
				select {
				case ev := <-ch:
					if int(ev.PID) != cmd.Process.Pid {
						continue
					}
					if ev.Type == events.EventHTTPReq {
						requests[strings.TrimPrefix(ev.Target, "GET ")]++
					}
					if ev.Type == events.EventHTTPResp && ev.Target == "GET /served" {
						answered++
					}
				default:
					drained = true
				}
			}
			for _, path := range []string{"/served", "/refused", "/unanswered"} {
				if requests[path] != tc.requests[path] {
					t.Errorf("%s: %d requests, want %d", path, requests[path], tc.requests[path])
				}
			}
			if answered != 1 {
				t.Errorf("/served: %d responses, want 1 read from the vectored write", answered)
			}
		})
	}
}

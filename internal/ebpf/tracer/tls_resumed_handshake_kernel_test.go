//go:build bpf_loadtest && linux

package tracer

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"github.com/gma1k/podtrace/internal/events"
)

const stubTLSLibrary = `
#define CALL __attribute__((noinline, visibility("default")))
#define BODY(n) __asm__ volatile("" : : "i"(n) : "memory")
CALL int gnutls_handshake(void *s, int ret) { BODY(1); return ret; }
CALL void gnutls_deinit(void *s) { BODY(2); }
CALL int mbedtls_ssl_handshake(void *s, int ret) { BODY(3); return ret; }
CALL void mbedtls_ssl_free(void *s) { BODY(4); }
CALL int mbedtls_ssl_session_reset(void *s) { BODY(5); return 0; }
CALL void SSL_clear(void *s) { BODY(6); }
CALL void SSL_free(void *s) { BODY(7); }
CALL int SSL_connect(void *s, int ret, int clears) { BODY(8); if (clears) SSL_clear(s); BODY(9); return ret; }
CALL int SSL_write(void *s, const void *buf, int len) { BODY(10); return len; }
`

const stubTLSDriver = `
import ctypes, sys, time
lib = ctypes.CDLL(sys.argv[1])
session = ctypes.create_string_buffer(64)
for step in sys.argv[2].split(","):
    name, *args = step.split(":")
    if name == "wait":
        time.sleep(int(args[0]) / 1000)
    else:
        getattr(lib, name)(session, *[int(a) for a in args])
`

const gnutlsNonBlockingClient = `
import ctypes, select, socket, sys
g = ctypes.CDLL("libgnutls.so.30")
s = socket.create_connection((sys.argv[1], int(sys.argv[2])))
s.setblocking(False)
session, cred = ctypes.c_void_p(), ctypes.c_void_p()
g.gnutls_certificate_allocate_credentials(ctypes.byref(cred))
g.gnutls_init(ctypes.byref(session), 2 | 8)
g.gnutls_set_default_priority(session)
g.gnutls_credentials_set(session, 1, cred)
g.gnutls_transport_set_int2(session, s.fileno(), s.fileno())
calls = 0
while True:
    ret = g.gnutls_handshake(session)
    calls += 1
    if ret != -28:
        break
    select.select([s], [], [], 5)
g.gnutls_deinit(session)
assert ret == 0 and calls > 1, (ret, calls)
`

const mbedtlsNonBlockingClient = `
import ctypes, select, socket, sys
m, c = ctypes.CDLL("libmbedtls.so.21"), ctypes.CDLL("libmbedcrypto.so.16")
s = socket.create_connection((sys.argv[1], int(sys.argv[2])))
s.setblocking(False)
ssl, conf, entropy, drbg = (ctypes.create_string_buffer(1 << 16) for _ in range(4))
fd = ctypes.c_int(s.fileno())
m.mbedtls_ssl_init(ssl)
m.mbedtls_ssl_config_init(conf)
c.mbedtls_entropy_init(entropy)
c.mbedtls_ctr_drbg_init(drbg)
c.psa_crypto_init()
assert c.mbedtls_ctr_drbg_seed(drbg, c.mbedtls_entropy_func, entropy, None, 0) == 0
assert m.mbedtls_ssl_config_defaults(conf, 0, 0, 0) == 0
m.mbedtls_ssl_conf_authmode(conf, 0)
m.mbedtls_ssl_conf_rng(conf, c.mbedtls_ctr_drbg_random, drbg)
assert m.mbedtls_ssl_setup(ssl, conf) == 0
assert m.mbedtls_ssl_set_hostname(ssl, b"localhost") == 0
m.mbedtls_ssl_set_bio(ssl, ctypes.byref(fd), m.mbedtls_net_send, m.mbedtls_net_recv, None)
calls = 0
while True:
    ret = m.mbedtls_ssl_handshake(ssl)
    calls += 1
    if ret not in (-0x6900, -0x6880, -0x7B00):
        break
    select.select([s], [], [], 5)
m.mbedtls_ssl_free(ssl)
assert ret == 0 and calls > 1, (hex(ret), calls)
`

type reportedHandshake struct {
	latency time.Duration
	err     int32
}

type handshakeRecorder struct {
	mu    sync.Mutex
	byPID map[uint32][]reportedHandshake
}

func (r *handshakeRecorder) of(cmd *exec.Cmd) []reportedHandshake {
	time.Sleep(700 * time.Millisecond)
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byPID[uint32(cmd.Process.Pid)]
}

func recordHandshakes(t *testing.T, tr *Tracer) *handshakeRecorder {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ch := make(chan *events.Event, 1<<16)
	r := &handshakeRecorder{byPID: map[uint32][]reportedHandshake{}}
	go func() {
		for {
			select {
			case ev := <-ch:
				if ev.Type == events.EventTLSHandshake {
					r.mu.Lock()
					r.byPID[ev.PID] = append(r.byPID[ev.PID], reportedHandshake{time.Duration(ev.LatencyNS), ev.Error})
					r.mu.Unlock()
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	if err := tr.Start(ctx, ch); err != nil {
		t.Fatalf("Start: %v", err)
	}
	return r
}

func handshakeTracer(t *testing.T) (*Tracer, string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3 here")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("cannot raise memlock: %v", err)
	}
	tr, err := NewTracer()
	if err != nil {
		t.Skipf("cannot load the podtrace object here: %v", err)
	}
	t.Cleanup(func() { _ = tr.Stop() })
	return tr, python
}

func buildStubTLSLibrary(t *testing.T) string {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler here")
	}
	dir := t.TempDir()
	src, lib := filepath.Join(dir, "stub.c"), filepath.Join(dir, "libstubtls.so")
	if err := os.WriteFile(src, []byte(stubTLSLibrary), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-O1", "-shared", "-fPIC", "-fno-builtin", "-o", lib, src).CombinedOutput(); err != nil {
		t.Fatalf("build the stub library: %v %s", err, out)
	}
	return lib
}

func attachTLSCalls(t *testing.T, tr *Tracer, lib string, paired, entryOnly []string) {
	t.Helper()
	exe, err := link.OpenExecutable(lib)
	if err != nil {
		t.Fatal(err)
	}
	for _, symbol := range paired {
		attachLibraryProbe(t, tr, exe, symbol, "uprobe_"+symbol, false)
		attachLibraryProbe(t, tr, exe, symbol, "uretprobe_"+symbol, true)
	}
	for _, symbol := range entryOnly {
		attachLibraryProbe(t, tr, exe, symbol, "uprobe_"+symbol, false)
	}
}

func TestKernelAHandshakeIsTimedFromItsFirstCall(t *testing.T) {
	lib := buildStubTLSLibrary(t)
	tr, python := handshakeTracer(t)
	attachTLSCalls(t, tr, lib,
		[]string{"gnutls_handshake", "mbedtls_ssl_handshake", "SSL_connect"},
		[]string{"gnutls_deinit", "mbedtls_ssl_free", "mbedtls_ssl_session_reset", "SSL_clear", "SSL_free"})
	recorder := recordHandshakes(t, tr)

	const long, short = 300 * time.Millisecond, 100 * time.Millisecond
	type want struct {
		min, max time.Duration
		failed   bool
	}
	slow, quick := want{min: long, max: 2 * time.Second}, want{max: short}
	failed := func(w want) want { w.failed = true; return w }
	for _, tc := range []struct {
		name, steps string
		want        []want
	}{
		{"gnutls waits", "gnutls_handshake:-28,wait:300,gnutls_handshake:-52,gnutls_handshake:0", []want{slow}},
		{"gnutls fails after a wait", "gnutls_handshake:-28,wait:300,gnutls_handshake:-12,gnutls_deinit", []want{failed(slow)}},
		{"gnutls is abandoned", "gnutls_handshake:-28,wait:300,gnutls_deinit,gnutls_handshake:0", []want{failed(slow), quick}},
		{"gnutls handshakes again", "gnutls_handshake:0,wait:300,gnutls_handshake:0", []want{quick, quick}},
		{"mbedtls waits", "mbedtls_ssl_handshake:-26880,wait:300,mbedtls_ssl_handshake:-26752,mbedtls_ssl_handshake:0", []want{slow}},
		{"mbedtls is freed", "mbedtls_ssl_handshake:-26880,wait:300,mbedtls_ssl_free,mbedtls_ssl_handshake:0", []want{failed(slow), quick}},
		{"mbedtls is reset", "mbedtls_ssl_handshake:0,mbedtls_ssl_session_reset,wait:300,mbedtls_ssl_handshake:0", []want{quick, quick}},
		{"openssl object is cleared", "SSL_connect:1:0,SSL_clear,wait:300,SSL_connect:1:0", []want{quick, quick}},
		{"openssl clears inside the handshake", "SSL_connect:-1:1,wait:300,SSL_connect:1:1", []want{slow}},
		{"openssl repeats a finished handshake", "SSL_connect:1:0,SSL_connect:1:0", []want{quick}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(python, "-I", "-c", stubTLSDriver, lib, tc.steps)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("driver: %v %s", err, out)
			}
			got := recorder.of(cmd)
			if len(got) != len(tc.want) {
				t.Fatalf("handshakes reported: %v, want %d", got, len(tc.want))
			}
			for i, w := range tc.want {
				if got[i].latency < w.min || got[i].latency > w.max || (got[i].err != 0) != w.failed {
					t.Errorf("handshake %d = %v, want a latency within [%v, %v], failed=%v", i, got[i], w.min, w.max, w.failed)
				}
			}
		})
	}
}

func delayedProxy(t *testing.T, target string, delay time.Duration) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	go func() {
		for {
			client, err := lis.Accept()
			if err != nil {
				return
			}
			go func() {
				time.Sleep(delay)
				server, err := net.Dial("tcp", target)
				if err != nil {
					_ = client.Close()
					return
				}
				go func() { _, _ = io.Copy(server, client); _ = server.Close() }()
				_, _ = io.Copy(client, server)
				_ = client.Close()
			}()
		}
	}()
	return lis.Addr().String()
}

func TestKernelRealNonBlockingHandshakesIncludeTheirWait(t *testing.T) {
	const delay = 300 * time.Millisecond
	for _, tc := range []struct{ name, lib, symbol, client string }{
		{"gnutls", "/usr/lib/x86_64-linux-gnu/libgnutls.so.30", "gnutls_handshake", gnutlsNonBlockingClient},
		{"mbedtls", "/usr/lib/x86_64-linux-gnu/libmbedtls.so.21", "mbedtls_ssl_handshake", mbedtlsNonBlockingClient},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := os.Stat(tc.lib); err != nil {
				t.Skipf("no %s here", tc.lib)
			}
			tr, python := handshakeTracer(t)
			attachTLSCalls(t, tr, tc.lib, []string{tc.symbol}, nil)
			recorder := recordHandshakes(t, tr)
			cmd := exec.Command(python, append([]string{"-I", "-c", tc.client}, hostPort(delayedProxy(t, tlsServer(t), delay))...)...)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("client: %v %s", err, out)
			}
			got := recorder.of(cmd)
			if len(got) != 1 || got[0].err != 0 || got[0].latency < delay-50*time.Millisecond {
				t.Errorf("handshakes reported: %v, want one without an error that took about %v", got, delay)
			}
		})
	}
}

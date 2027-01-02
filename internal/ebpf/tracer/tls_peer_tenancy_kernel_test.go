//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

const tlsPeerDriver = `
import ctypes, socket, sys
lib = ctypes.CDLL(sys.argv[1])
sessions = ctypes.create_string_buffer(64 * 16)
sys.stdin.readline()
s = socket.create_connection((sys.argv[2], int(sys.argv[3])))
s.sendall(b"x")
print(ctypes.addressof(sessions), flush=True)
for line in iter(sys.stdin.readline, ""):
    index, path = line.split()
    request = b"GET %s HTTP/1.1\r\nHost: tenant.test\r\n\r\n" % path.encode()
    lib.SSL_write(ctypes.byref(sessions, 64 * int(index)), request, len(request))
    print("sent", flush=True)
`

type tlsPeerProcess struct {
	cmd      *exec.Cmd
	in       io.Writer
	out      *bufio.Scanner
	sessions uint64
}

func (p *tlsPeerProcess) line(t *testing.T) string {
	t.Helper()
	if !p.out.Scan() {
		t.Fatal("the TLS driver stopped")
	}
	return p.out.Text()
}

func (p *tlsPeerProcess) request(t *testing.T, session int, path string) {
	t.Helper()
	if _, err := fmt.Fprintln(p.in, session, path); err != nil {
		t.Fatal(err)
	}
	p.line(t)
}

func startTLSPeerProcess(t *testing.T, python, lib, addr, cgroup string) *tlsPeerProcess {
	t.Helper()
	hp := hostPort(addr)
	cmd := exec.Command(python, "-I", "-c", tlsPeerDriver, lib, hp[0], hp[1])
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
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	if err := os.WriteFile(cgroup+"/cgroup.procs", []byte(strconv.Itoa(cmd.Process.Pid)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(in, "go"); err != nil {
		t.Fatal(err)
	}
	p := &tlsPeerProcess{cmd: cmd, in: in, out: bufio.NewScanner(out)}
	if p.sessions, err = strconv.ParseUint(p.line(t), 10, 64); err != nil {
		t.Fatal(err)
	}
	return p
}

func mix64(h uint64) uint64 {
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	h *= 0xc4ceb9fe1a85ec53
	return h ^ h>>33
}

func (p *tlsPeerProcess) connID(session int) uint64 {
	return mix64((p.sessions + 64*uint64(session)) ^ uint64(p.cmd.Process.Pid)*0x9e3779b97f4a7c15)
}

func socketOwnedBy(t *testing.T, tr *Tracer, cgroup uint64) uint64 {
	t.Helper()
	var sk uint64
	var owner struct {
		CgroupID uint64
		PID, _   uint32
		Comm     [16]byte
	}
	it := tr.collection.Maps["sk_owner"].Iterate()
	for it.Next(&sk, &owner) {
		if owner.CgroupID == cgroup {
			return sk
		}
	}
	t.Fatalf("no socket of cgroup %d (%v)", cgroup, it.Err())
	return 0
}

func TestKernelATLSPeerNeverComesFromAnotherCgroupsSocket(t *testing.T) {
	lib := buildStubTLSLibrary(t)
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3 here")
	}
	lis, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	go func() {
		for {
			if _, err := lis.Accept(); err != nil {
				return
			}
		}
	}()
	own, other := newFSWorker(t, "tls-own"), newFSWorker(t, "tls-other")
	tr := fsTracer(t, "fentry", own, other)
	if tr.collection.Programs["uretprobe_SSL_write"] == nil {
		t.Skip("this kernel runs no TLS plaintext programs")
	}
	attachTLSCalls(t, tr, lib, []string{"SSL_write"}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ch := make(chan *events.Event, 1<<14)
	if err := tr.Start(ctx, ch); err != nil {
		t.Fatal(err)
	}
	if err := tr.SetCgroups([]string{own.cgroup, other.cgroup}); err != nil {
		t.Fatal(err)
	}
	mine := startTLSPeerProcess(t, python, lib, lis.Addr().String(), own.cgroup)
	startTLSPeerProcess(t, python, lib, lis.Addr().String(), other.cgroup)
	ownSocket, otherSocket := socketOwnedBy(t, tr, own.id), socketOwnedBy(t, tr, other.id)
	serverPort := uint16(addrPort(t, lis.Addr().String()))

	bind := func(session int, sk uint64) {
		if err := tr.collection.Maps["tls_conn_sk"].Put(mine.connID(session), sk); err != nil {
			t.Fatal(err)
		}
	}
	stashes := tr.collection.Maps["tcp_peer_stash"]
	key := struct {
		PidTgid uint64
		Pair, _ uint32
	}{PidTgid: uint64(mine.cmd.Process.Pid)<<32 | uint64(mine.cmd.Process.Pid), Pair: 3}

	bind(0, ownSocket)
	mine.request(t, 0, "/own-bound")
	bind(1, otherSocket)
	mine.request(t, 1, "/other-bound")

	raw, err := stashes.LookupBytes(key)
	if err != nil || len(raw) < 8 {
		t.Fatalf("no stash of the worker's send: %v", err)
	}
	for i := 0; i < 8; i++ {
		raw[len(raw)-8+i] = byte(otherSocket >> (8 * i))
	}
	if err := stashes.Put(key, raw); err != nil {
		t.Fatal(err)
	}
	mine.request(t, 2, "/other-guessed")
	time.Sleep(500 * time.Millisecond)

	want := map[string]uint16{"/own-bound": serverPort, "/other-bound": serverPort, "/other-guessed": 0}
	sport := map[string]uint16{}
	got := map[string]uint16{}
	for drained := false; !drained; {
		select {
		case ev := <-ch:
			for path := range want {
				if ev.Type == events.EventHTTPReq && ev.CgroupID == own.id && strings.Contains(ev.Target, path) {
					got[path], sport[path] = ev.PeerDstPort, ev.PeerSrcPort
				}
			}
		default:
			drained = true
		}
	}
	for path, port := range want {
		if p, ok := got[path]; !ok || p != port {
			t.Errorf("%s: peer port %d (reported %v), want %d", path, p, ok, port)
		}
	}
	if sport["/other-bound"] != sport["/own-bound"] {
		t.Errorf("a binding to another cgroup's socket named its local port %d, want this connection's %d",
			sport["/other-bound"], sport["/own-bound"])
	}
}

//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gma1k/podtrace/internal/ebpf/kernelagg"
	"github.com/gma1k/podtrace/internal/events"
)

const (
	connectWorkerFamily = "PODTRACE_CONNECT_WORKER_FAMILY"
	connectWorkerOpen   = "PODTRACE_CONNECT_WORKER_OPEN"
	connectWorkerFull   = "PODTRACE_CONNECT_WORKER_FULL"
	connectWorkerClosed = "PODTRACE_CONNECT_WORKER_CLOSED"

	acceptedConnects   = 2
	refusedConnects    = 3
	unansweredConnects = 4
	occupiedConnects   = 5
)

type connectCounts struct{ ok, failed, unanswered, failedCalls uint64 }

var expectedConnects = connectCounts{
	ok:          acceptedConnects + 1,
	failed:      refusedConnects,
	unanswered:  unansweredConnects,
	failedCalls: occupiedConnects,
}

func loopbackAddress(family, port int) unix.Sockaddr {
	if family == unix.AF_INET6 {
		return &unix.SockaddrInet6{Port: port, Addr: [16]byte{15: 1}}
	}
	return &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}
}

func boundSocket(t *testing.T, family, port int) int {
	t.Helper()
	fd, err := unix.Socket(family, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Skipf("no address family %d here: %v", family, err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		t.Fatal(err)
	}
	if err := unix.Bind(fd, loopbackAddress(family, port)); err != nil {
		t.Skipf("no loopback for address family %d here: %v", family, err)
	}
	return fd
}

func listeningPort(t *testing.T, family, backlog int) int {
	t.Helper()
	fd := boundSocket(t, family, 0)
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.Listen(fd, backlog); err != nil {
		t.Fatal(err)
	}
	return boundPort(t, fd)
}

func connectFor(t *testing.T, family, port int, patience time.Duration) (fd int, connected bool) {
	t.Helper()
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Connect(fd, loopbackAddress(family, port)); err == nil {
		return fd, true
	} else if err != unix.EINPROGRESS {
		t.Fatal(err)
	}
	ready, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}, int(patience.Milliseconds()))
	if err != nil && err != unix.EINTR {
		t.Fatal(err)
	}
	return fd, ready > 0
}

func portThatDropsConnects(t *testing.T, family int) int {
	t.Helper()
	port := listeningPort(t, family, 0)
	for i := 0; i < 8; i++ {
		fd, connected := connectFor(t, family, port, 300*time.Millisecond)
		t.Cleanup(func() { _ = unix.Close(fd) })
		if !connected {
			return port
		}
	}
	t.Skip("the accept queue never filled up")
	return 0
}

func TestKernelConnectWorker(t *testing.T) {
	number := func(name string) int {
		n, _ := strconv.Atoi(os.Getenv(name))
		return n
	}
	family := number(connectWorkerFamily)
	if family == 0 {
		t.Skip("only runs as the child of the connection outcome kernel test")
	}
	open, full, closed := number(connectWorkerOpen), number(connectWorkerFull), number(connectWorkerClosed)
	fmt.Println("ready")
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < acceptedConnects; i++ {
		fd, connected := connectFor(t, family, open, 5*time.Second)
		if !connected {
			t.Fatal("the open port did not accept")
		}
		_ = unix.Close(fd)
	}
	for i := 0; i < refusedConnects; i++ {
		fd, err := unix.Socket(family, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Connect(fd, loopbackAddress(family, closed)); err != unix.ECONNREFUSED {
			t.Fatalf("closed port: %v", err)
		}
		_ = unix.Close(fd)
	}
	for i := 0; i < unansweredConnects; i++ {
		fd, connected := connectFor(t, family, full, 50*time.Millisecond)
		if connected {
			t.Fatal("the full port accepted")
		}
		_ = unix.Close(fd)
	}
	first := boundSocket(t, family, 0)
	if err := unix.Connect(first, loopbackAddress(family, open)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < occupiedConnects; i++ {
		fd := boundSocket(t, family, boundPort(t, first))
		if err := unix.Connect(fd, loopbackAddress(family, open)); err != unix.EADDRNOTAVAIL {
			t.Fatalf("connect from an occupied port: %v", err)
		}
		_ = unix.Close(fd)
	}
	fmt.Println("done")
	syscall.Exit(0)
}

func runConnectWorker(t *testing.T, w fsWorker, family int) {
	t.Helper()
	closed := boundSocket(t, family, 0)
	defer func() { _ = unix.Close(closed) }()
	runInCgroup(t, w.cgroup, "TestKernelConnectWorker",
		fmt.Sprintf("%s=%d", connectWorkerFamily, family),
		fmt.Sprintf("%s=%d", connectWorkerOpen, listeningPort(t, family, 64)),
		fmt.Sprintf("%s=%d", connectWorkerFull, portThatDropsConnects(t, family)),
		fmt.Sprintf("%s=%d", connectWorkerClosed, boundPort(t, closed)))
}

func connectsFromEvents(t *testing.T, tr *Tracer, w fsWorker, family int) (got connectCounts) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan *events.Event, 1<<16)
	if err := tr.Start(ctx, ch); err != nil {
		t.Fatal(err)
	}
	runConnectWorker(t, w, family)
	time.Sleep(time.Second)
	for {
		select {
		case e := <-ch:
			switch {
			case e.CgroupID != w.id:
			case e.Type == events.EventConnect && e.Error != 0:
				got.failedCalls++
			case e.Type != events.EventConnectResult:
			case events.IsUnansweredConnect(e):
				got.unanswered++
			case e.Error != 0:
				got.failed++
			default:
				got.ok++
			}
		default:
			return got
		}
	}
}

func connectsFromKernelRows(t *testing.T, tr *Tracer, w fsWorker, family int) (got connectCounts) {
	t.Helper()
	runConnectWorker(t, w, family)
	rows, err := tr.DrainKernelMetrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		variant := kernelagg.DecodeVariant(row.Key.Variant)
		switch {
		case row.Key.CgroupID != w.id:
		case events.EventType(row.Key.EventType) == events.EventConnect && variant.IsError:
			got.failedCalls += row.Value.Count
		case events.EventType(row.Key.EventType) != events.EventConnectResult:
		case variant.IsError:
			got.failed += row.Value.Count
		case variant.Transport == events.ConnectResultUnanswered:
			got.unanswered += row.Value.Count
		default:
			got.ok += row.Value.Count
		}
	}
	return got
}

func TestKernelEveryConnectionAttemptEndsInExactlyOneOutcome(t *testing.T) {
	for name, family := range map[string]int{"ipv4": unix.AF_INET, "ipv6": unix.AF_INET6} {
		for path, tc := range map[string]struct {
			mode  kernelagg.Mode
			count func(*testing.T, *Tracer, fsWorker, int) connectCounts
		}{
			"events":      {kernelagg.ModeOff, connectsFromEvents},
			"kernel rows": {kernelagg.ModeBypass, connectsFromKernelRows},
		} {
			t.Run(name+" "+path, func(t *testing.T) {
				w := newFSWorker(t, fmt.Sprintf("connect-%s-%d", name, tc.mode))
				tr := fsTracer(t, "kprobe", w)
				if err := tr.SetKernelAggregationMode(tc.mode); err != nil {
					t.Fatal(err)
				}
				if got := tc.count(t, tr, w, family); got != expectedConnects {
					t.Errorf("outcomes = %+v, want %+v", got, expectedConnects)
				}
			})
		}
	}
}

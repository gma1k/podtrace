//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/gma1k/podtrace/internal/ebpf/kernelagg"
	"github.com/gma1k/podtrace/internal/events"
)

const (
	transferWorkerMode = "PODTRACE_TRANSFER_WORKER"
	transferWorkerFile = "PODTRACE_TRANSFER_WORKER_FILE"
	transferWorkerAddr = "PODTRACE_TRANSFER_WORKER_ADDR"

	largeTransfer  = 16 << 20
	largeTransfers = 3
	peekedMessage  = 1000
	peeks          = 20
)

func connectBlocking(t *testing.T, addr string, family, kind int) int {
	t.Helper()
	_, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(family, kind, 0)
	if err != nil {
		t.Fatal(err)
	}
	var sa unix.Sockaddr = &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}
	if family == unix.AF_INET6 {
		sa = &unix.SockaddrInet6{Port: port, Addr: [16]byte{15: 1}}
	}
	if err := unix.Connect(fd, sa); err != nil {
		t.Fatal(err)
	}
	return fd
}

func peekThenReceive(t *testing.T, fd int) {
	t.Helper()
	buf := make([]byte, 2*peekedMessage)
	want := mustIO(t, peekedMessage)
	for i := 0; i < peeks; i++ {
		n, _, err := unix.Recvfrom(fd, buf, unix.MSG_PEEK)
		want(n, err)
	}
	n, _, err := unix.Recvfrom(fd, buf, 0)
	want(n, err)
}

func TestKernelTransferWorker(t *testing.T) {
	mode := os.Getenv(transferWorkerMode)
	if mode == "" {
		t.Skip("only runs as the child of the transfer size kernel tests")
	}
	addr := os.Getenv(transferWorkerAddr)
	var fd int
	switch mode {
	case "file":
		f, err := unix.Open(os.Getenv(transferWorkerFile), unix.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		fd = f
	case "tcp-send", "tcp-peek":
		fd = connectBlocking(t, addr, unix.AF_INET, unix.SOCK_STREAM)
	case "udp-peek":
		fd = connectBlocking(t, addr, unix.AF_INET, unix.SOCK_DGRAM)
	case "udp6-peek":
		fd = connectBlocking(t, addr, unix.AF_INET6, unix.SOCK_DGRAM)
	}
	fmt.Println("ready")
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	large := mustIO(t, largeTransfer)
	switch mode {
	case "file":
		buf := make([]byte, largeTransfer)
		for i := 0; i < largeTransfers; i++ {
			large(unix.Pwrite(fd, buf, 0))
			large(unix.Pread(fd, buf, 0))
		}
	case "tcp-send":
		buf := make([]byte, largeTransfer)
		for i := 0; i < largeTransfers; i++ {
			large(unix.Write(fd, buf))
		}
	case "tcp-peek":
		peekThenReceive(t, fd)
	case "udp-peek", "udp6-peek":
		if _, err := unix.Write(fd, []byte("go")); err != nil {
			t.Fatal(err)
		}
		peekThenReceive(t, fd)
	}
	fmt.Println("done")
	syscall.Exit(0)
}

func transferServer(t *testing.T, mode string) string {
	t.Helper()
	switch mode {
	case "tcp-send", "tcp-peek":
		lis, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = lis.Close() })
		go func() {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			if mode == "tcp-peek" {
				_, _ = c.Write(make([]byte, peekedMessage))
			}
			buf := make([]byte, 1<<20)
			for {
				if _, err := c.Read(buf); err != nil {
					_ = c.Close()
					return
				}
			}
		}()
		return lis.Addr().String()
	case "udp-peek", "udp6-peek":
		network, addr := "udp4", "127.0.0.1:0"
		if mode == "udp6-peek" {
			network, addr = "udp6", "[::1]:0"
		}
		pc, err := net.ListenPacket(network, addr)
		if err != nil {
			t.Skipf("no %s here: %v", network, err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			buf := make([]byte, 16)
			_, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(make([]byte, peekedMessage), from)
		}()
		return pc.LocalAddr().String()
	}
	return ""
}

func transferRows(t *testing.T, mechanism, mode string) fsCounts {
	t.Helper()
	w := newFSWorker(t, "transfer-"+mode+"-"+mechanism)
	tr := fsTracer(t, mechanism, w)
	if err := tr.SetKernelAggregationMode(kernelagg.ModeBypass); err != nil {
		t.Fatal(err)
	}
	runInCgroup(t, w.cgroup, "TestKernelTransferWorker",
		transferWorkerMode+"="+mode, transferWorkerFile+"="+w.file, transferWorkerAddr+"="+transferServer(t, mode))
	rows, err := tr.DrainKernelMetrics()
	if err != nil {
		t.Fatal(err)
	}
	return fsRows(rows, w.id)
}

func TestKernelALargeTransferIsCountedInFull(t *testing.T) {
	forEachMechanism(t, func(t *testing.T, mechanism string) {
		file := transferRows(t, mechanism, "file")
		for _, typ := range []events.EventType{events.EventRead, events.EventWrite} {
			if got := file[typ]; got.Count != largeTransfers || got.Bytes != largeTransfers*largeTransfer {
				t.Errorf("event type %d: %d operations of %d bytes, want %d of %d",
					typ, got.Count, got.Bytes, largeTransfers, largeTransfers*largeTransfer)
			}
		}
		if got := transferRows(t, mechanism, "tcp-send")[events.EventTCPSend]; got.Bytes != largeTransfers*largeTransfer {
			t.Errorf("sends = %d bytes, want %d", got.Bytes, largeTransfers*largeTransfer)
		}
	})
}

func TestKernelAPeekedReceiveCountsItsBytesOnce(t *testing.T) {
	forEachMechanism(t, func(t *testing.T, mechanism string) {
		for mode, typ := range map[string]events.EventType{
			"tcp-peek":  events.EventTCPRecv,
			"udp-peek":  events.EventUDPRecv,
			"udp6-peek": events.EventUDPRecv,
		} {
			t.Run(mode, func(t *testing.T) {
				got := transferRows(t, mechanism, mode)[typ]
				if got.Bytes != peekedMessage {
					t.Errorf("received %d bytes, want the %d that left the queue", got.Bytes, peekedMessage)
				}
				if got.Count != peeks+1 {
					t.Errorf("%d receive calls, want %d", got.Count, peeks+1)
				}
			})
		}
	})
}

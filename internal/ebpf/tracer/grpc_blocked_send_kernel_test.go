//go:build bpf_loadtest && linux

package tracer

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/gma1k/podtrace/internal/events"
)

func grpcHeadersFrame(path string) []byte {
	block := append([]byte{0x83, 0x44, byte(len(path))}, path...)
	return append([]byte{0, 0, byte(len(block)), 1, 4, 0, 0, 0, 1}, block...)
}

func sendOnceTheSocketDrains(t *testing.T, frame []byte) (blocked int) {
	t.Helper()
	lis, err := net.Listen("tcp4", "127.0.0.1:50051")
	if err != nil {
		t.Skipf("cannot listen on the gRPC port: %v", err)
	}
	defer func() { _ = lis.Close() }()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	fd := connectBlocking(t, lis.Addr().String(), unix.AF_INET, unix.SOCK_STREAM)
	defer func() { _ = unix.Close(fd) }()
	server, err := lis.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	filler := make([]byte, 64<<10)
	for full := 0; full < 5; {
		if _, err := unix.Write(fd, filler); err == unix.EAGAIN {
			full++
			time.Sleep(20 * time.Millisecond)
		} else if err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		if _, err := unix.Write(fd, frame); err != unix.EAGAIN {
			t.Skipf("the full socket took the frame: %v", err)
		}
		blocked++
	}
	go func() {
		buf := make([]byte, 1<<20)
		for {
			if _, err := server.Read(buf); err != nil {
				return
			}
		}
	}()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := unix.Write(fd, frame); err == nil {
			return blocked
		} else if err != unix.EAGAIN || time.Now().After(deadline) {
			t.Fatal(err)
		}
		blocked++
	}
}

func TestKernelAGRPCSendThatWouldBlockIsNotACall(t *testing.T) {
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
	ch := make(chan *events.Event, 1<<16)
	if err := tr.Start(ctx, ch); err != nil {
		t.Fatalf("Start: %v", err)
	}
	path := fmt.Sprintf("/blocked.Service/M%d", time.Now().UnixNano())
	blocked := sendOnceTheSocketDrains(t, grpcHeadersFrame(path))
	time.Sleep(time.Second)

	var got []int32
	for drained := false; !drained; {
		select {
		case ev := <-ch:
			if ev.Type == events.EventGRPCMethod && ev.Target == path {
				got = append(got, ev.Error)
			}
		default:
			drained = true
		}
	}
	if len(got) != 1 || got[0] != 0 {
		t.Errorf("one call, retried after %d sends that would have blocked, was reported with errors %v, want it once without an error", blocked, got)
	}
}

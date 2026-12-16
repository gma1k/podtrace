//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"context"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"

	"github.com/gma1k/podtrace/internal/ebpf/probes"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/safeconv"
)

type lateJoinCounts struct {
	requests, responses, named, anonymous int
}

func countLateJoinEvent(counts map[events.HTTPRole]*lateJoinCounts, ev *events.Event, pid uint32) {
	if ev.PID != pid || (ev.Type != events.EventHTTPReq && ev.Type != events.EventHTTPResp) ||
		strings.Contains(ev.Target, "Warmup") {
		return
	}
	c := counts[ev.HTTPRole()]
	if c == nil {
		return
	}
	if ev.Type == events.EventHTTPReq {
		c.requests++
	} else {
		c.responses++
	}
	if grpcPairsMethod(ev.Target) >= 0 {
		c.named++
	} else {
		c.anonymous++
	}
}

func TestKernelAGRPCCallOnAConnectionOpenedBeforeCaptureCountsOnce(t *testing.T) {
	cmd := grpcPairsCommand(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("cannot raise memlock: %v", err)
	}
	tr, err := NewTracer()
	if err != nil {
		t.Skipf("cannot load the podtrace object here: %v", err)
	}
	t.Cleanup(func() { _ = tr.Stop() })
	if !tr.joinsGRPC() {
		t.Skip("this object has no HTTP/2 decoder ring buffer")
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	out := bufio.NewReader(stdout)
	if line, err := out.ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("fixture said %q, %v", line, err)
	}
	pid := safeconv.IntToUint32(cmd.Process.Pid)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan *events.Event, 1<<18)
	if err := tr.Start(ctx, ch); err != nil {
		t.Fatalf("Start: %v", err)
	}
	tr.attachGlobalProtocolProbesOnce()
	links := probes.AttachGoGRPCProbes(tr.collection, pid)
	t.Cleanup(func() {
		for _, l := range links {
			_ = l.Close()
		}
	})
	if len(links) < 5 {
		t.Fatalf("attached %d gRPC uprobes, want the 3 header sites and the framer reads and writes", len(links))
	}
	counts := map[events.HTTPRole]*lateJoinCounts{
		events.HTTPRoleClient: {},
		events.HTTPRoleServer: {},
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case ev := <-ch:
				countLateJoinEvent(counts, ev, pid)
			case <-stop:
				for {
					select {
					case ev := <-ch:
						countLateJoinEvent(counts, ev, pid)
					default:
						return
					}
				}
			}
		}
	}()
	if _, err := io.WriteString(stdin, "\n"); err != nil {
		t.Fatal(err)
	}

	total := 0
	for i := 0; i < grpcPairsConns; i++ {
		line, err := out.ReadString('\n')
		if err != nil {
			t.Fatalf("fixture counts: %v", err)
		}
		fields := strings.Fields(line)
		n, _ := strconv.Atoi(fields[len(fields)-1])
		total += n
	}
	time.Sleep(2 * time.Second)
	close(stop)
	<-done
	if total < 1000 {
		t.Fatalf("the fixture made only %d calls", total)
	}
	for role, c := range counts {
		t.Logf("role %v: %d calls, %d requests, %d responses, %d named, %d anonymous",
			role, total, c.requests, c.responses, c.named, c.anonymous)
		for kind, n := range map[string]int{"requests": c.requests, "responses": c.responses} {
			if n*100 > total*103 {
				t.Errorf("role %v: %d %s for %d calls; calls on a connection opened before capture count twice",
					role, n, kind, total)
			}
			if n*100 < total*90 {
				t.Errorf("role %v: %d %s for %d calls; the join dropped calls neither source kept",
					role, n, kind, total)
			}
		}
		if c.anonymous*100 > (c.requests+c.responses)*3 {
			t.Errorf("role %v: %d of %d events lost their method", role, c.anonymous, c.requests+c.responses)
		}
	}
}

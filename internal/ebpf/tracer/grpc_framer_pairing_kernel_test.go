//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"

	"github.com/gma1k/podtrace/internal/ebpf/probes"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/safeconv"
)

const grpcPairsConns = 4

func grpcPairsCommand(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("./grpcpairs", "3")
	cmd.Dir = installFixture(t, exec.Command("go", "install", "-ldflags=-w", "./testdata/grpcpairs"))
	return cmd
}

func grpcPairsMethod(target string) int {
	for i := 0; i < grpcPairsConns; i++ {
		if strings.Contains(target, fmt.Sprintf("/demo.Conn%d/Call", i)) {
			return i
		}
	}
	return -1
}

func TestKernelGRPCResponsesWithoutDWARFCarryTheirOwnConnectionsMethod(t *testing.T) {
	cmd := grpcPairsCommand(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("cannot raise memlock: %v", err)
	}
	tr, err := NewTracer()
	if err != nil {
		t.Skipf("cannot load the podtrace object here: %v", err)
	}
	t.Cleanup(func() { _ = tr.Stop() })
	for _, prog := range []string{"uprobe_grpc_go_framer_read", "uprobe_grpc_go_framer_write_headers"} {
		if tr.collection.Programs[prog] == nil {
			t.Fatalf("the object has no %s", prog)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan *events.Event, 1<<18)
	if err := tr.Start(ctx, ch); err != nil {
		t.Fatalf("Start: %v", err)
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
	links := probes.AttachGoGRPCProbes(tr.collection, pid)
	t.Cleanup(func() {
		for _, l := range links {
			_ = l.Close()
		}
	})
	if len(links) < 5 {
		t.Fatalf("attached %d gRPC uprobes, want the 3 header sites and the framer reads and writes", len(links))
	}
	if _, err := io.WriteString(stdin, "\n"); err != nil {
		t.Fatal(err)
	}

	var calls [grpcPairsConns]int
	total := 0
	for i := 0; i < grpcPairsConns; i++ {
		line, err := out.ReadString('\n')
		if err != nil {
			t.Fatalf("fixture counts: %v", err)
		}
		fields := strings.Fields(line)
		n, _ := strconv.Atoi(fields[len(fields)-1])
		calls[grpcPairsMethod(fields[0])] = n
		total += n
	}
	time.Sleep(time.Second)

	var named [grpcPairsConns]int
	responses, unnamed := 0, 0
	for drained := false; !drained; {
		select {
		case ev := <-ch:
			if ev.PID != pid || ev.Type != events.EventHTTPResp || strings.Contains(ev.Target, "Warmup") {
				continue
			}
			responses++
			if i := grpcPairsMethod(ev.Target); i >= 0 {
				named[i]++
			} else {
				unnamed++
			}
		default:
			drained = true
		}
	}
	if responses < 1000 {
		t.Fatalf("saw %d responses for %d calls", responses, total)
	}
	if unnamed*100 > responses {
		t.Errorf("%d of %d responses lost the method of their request", unnamed, responses)
	}
	namedTotal := responses - unnamed
	for i := range named {
		want := float64(calls[i]) / float64(total)
		got := float64(named[i]) / float64(namedTotal)
		if got < want-0.03 || got > want+0.03 {
			t.Errorf("/demo.Conn%d/Call is %.1f%% of the named responses but %.1f%% of the calls: responses were paired across connections",
				i, 100*got, 100*want)
		}
	}
}

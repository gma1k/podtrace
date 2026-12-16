//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/ebpf/probes"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/safeconv"
)

func installFixture(t *testing.T, install *exec.Cmd) string {
	t.Helper()
	dir := t.TempDir()
	install.Env = append(os.Environ(), "CGO_ENABLED=0", "GOBIN="+dir)
	if out, err := install.CombinedOutput(); err != nil {
		t.Skipf("cannot build the fixture with %v: %v\n%s", install.Args, err, out)
	}
	return dir
}

func goHandlersCommand(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("./gohandlers", "3")
	cmd.Dir = installFixture(t, exec.Command("go", "install", "-ldflags=-w", "./testdata/gohandlers"))
	return cmd
}

type handlerRun struct {
	pid   uint32
	calls map[string]int
	done  []*events.Event
}

func runStampedHandlers(t *testing.T, cmd *exec.Cmd, results int) handlerRun {
	t.Helper()
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("cannot raise memlock: %v", err)
	}
	orig := config.RequestStamping
	config.RequestStamping = true
	t.Cleanup(func() { config.RequestStamping = orig })
	tr, err := NewTracer()
	if err != nil {
		t.Skipf("cannot load the podtrace object here: %v", err)
	}
	t.Cleanup(func() { _ = tr.Stop() })
	if err := tr.SetEnabledCategories([]string{"net"}); err != nil {
		t.Fatalf("network only: %v", err)
	}
	if err := tr.StampRequests(); err != nil {
		t.Fatalf("StampRequests: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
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
	run := handlerRun{pid: safeconv.IntToUint32(cmd.Process.Pid), calls: map[string]int{}}
	links := probes.AttachGoRequestProbes(tr.collection, run.pid)
	t.Cleanup(func() {
		for _, l := range links {
			_ = l.Close()
		}
	})
	if len(links) == 0 {
		t.Fatal("no Go request probes attached")
	}
	stop := make(chan struct{})
	collected := make(chan []*events.Event)
	go func() {
		var done []*events.Event
		keep := func(ev *events.Event) {
			if ev.PID == run.pid && ev.Type == events.EventRequestDone {
				done = append(done, ev)
			}
		}
		for {
			select {
			case ev := <-ch:
				keep(ev)
			case <-stop:
				for {
					select {
					case ev := <-ch:
						keep(ev)
					default:
						collected <- done
						return
					}
				}
			}
		}
	}()
	if _, err := io.WriteString(stdin, "\n"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < results; i++ {
		line, err := out.ReadString('\n')
		if err != nil {
			t.Fatalf("fixture counts: %v", err)
		}
		fields := strings.Fields(line)
		n, _ := strconv.Atoi(fields[len(fields)-1])
		run.calls[fields[0]] = n
	}
	time.Sleep(time.Second)
	close(stop)
	run.done = <-collected
	return run
}

func TestKernelGoHandlersNameTheRequestsTheyServe(t *testing.T) {
	run := runStampedHandlers(t, goHandlersCommand(t), 2)
	routes := map[uint32]*regexp.Regexp{
		0x100 | 1: regexp.MustCompile(`^GET /h1/item/\d+$`),
		0x100 | 2: regexp.MustCompile(`^GET /h2/item/\d+$`),
	}
	named := map[uint32]int{}
	for _, ev := range run.done {
		if strings.Contains(ev.Target, "warmup") {
			continue
		}
		re := routes[ev.TCPState]
		if re == nil {
			t.Errorf("request done of kind %#x: %q", ev.TCPState, ev.Target)
			continue
		}
		if !re.MatchString(ev.Target) {
			t.Errorf("request of kind %#x named %q", ev.TCPState, ev.Target)
			continue
		}
		named[ev.TCPState]++
	}
	for kind, route := range map[uint32]string{0x100 | 1: "/h1/item", 0x100 | 2: "/h2/item"} {
		calls := run.calls[route]
		if calls < 200 || named[kind]*100 < calls*99 {
			t.Errorf("%s: %d of %d served requests named", route, named[kind], calls)
		}
	}
}

func TestKernelGRPCHandlersWithoutDWARFNameTheirMethods(t *testing.T) {
	run := runStampedHandlers(t, grpcPairsCommand(t), grpcPairsConns)
	total := 0
	for _, n := range run.calls {
		total += n
	}
	named := map[string]int{}
	served := 0
	for _, ev := range run.done {
		if ev.TCPState != 0x100|3 || strings.Contains(ev.Target, "Warmup") {
			continue
		}
		served++
		if grpcPairsMethod(ev.Target) >= 0 && strings.HasPrefix(ev.Target, "/demo.") {
			named[ev.Target]++
		}
	}
	if served < 1000 || served*100 < total*95 {
		t.Fatalf("%d gRPC requests done for %d calls", served, total)
	}
	namedTotal := 0
	for method, calls := range run.calls {
		namedTotal += named[method]
		if named[method]*100 < calls*99 {
			t.Errorf("%s: %d of %d calls named", method, named[method], calls)
		}
	}
	if namedTotal*100 < served*99 {
		t.Errorf("%d of %d gRPC requests named", namedTotal, served)
	}
}

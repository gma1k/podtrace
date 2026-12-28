package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/diagnose/stacktrace"
	"github.com/gma1k/podtrace/internal/ebpf/oncpu"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/profiling"
	agentstatus "github.com/gma1k/podtrace/internal/status"
)

type longNames struct{}

func (longNames) ResolveFrame(_ context.Context, _ stacktrace.Origin, addr uint64) string {
	return fmt.Sprintf("%x_%s", addr, strings.Repeat("n", 4000))
}

func TestAWorkloadWithHugeSymbolsStillHasAFlameGraph(t *testing.T) {
	p := profiling.NewContinuousProfiler(
		func() profiling.FrameResolver { return longNames{} },
		func(uint64) (events.K8sMetadata, bool) {
			return events.K8sMetadata{Namespace: "shop", WorkloadName: "checkout"}, true
		})
	var d oncpu.Drained
	for i := uint64(1); i <= 700; i++ {
		stack := make([]uint64, 64)
		for f := range stack {
			stack[f] = uint64(0x1000 + f)
		}
		stack[0] = 0x100000 + i
		d.Samples = append(d.Samples, oncpu.Sample{CgroupID: 1, PID: 1, Stack: stack, Count: 1})
	}
	p.IngestOnCPU(d)

	rec := httptest.NewRecorder()
	profileHandler(p)(rec, httptest.NewRequest(http.MethodGet, "/profile?format=folded", nil))
	if rec.Body.Len() > agentstatus.MaxResponseBytes {
		t.Fatalf("served %d bytes, more than the status command reads", rec.Body.Len())
	}
	stacks, err := profiling.ParseFolded(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, s := range stacks[0].Stacks {
		total += s.Count
	}
	if total != 700 {
		t.Fatalf("samples = %d, want all 700 accounted for", total)
	}
}

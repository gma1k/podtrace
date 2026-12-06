package profiling

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/diagnose/stacktrace"
	"github.com/gma1k/podtrace/internal/events"
)

type hugeNameResolver struct{ name string }

func (r hugeNameResolver) ResolveFrame(context.Context, stacktrace.Origin, uint64) string {
	return r.name
}

func deepHugeStackProfiler(t *testing.T, name string) *ContinuousProfiler {
	t.Helper()
	p := NewContinuousProfiler(namingFactory(hugeNameResolver{name: name}), nil)
	stack := make([]uint64, config.MaxStackDepth)
	for i := range stack {
		stack[i] = uint64(0x1000 + i)
	}
	if err := p.Export(context.Background(), []*events.Event{schedSample("shop", "checkout", 1, stack...)}); err != nil {
		t.Fatalf("Export: %v", err)
	}
	return p
}

func TestFrameNamesAreCutBeforeTheyAreRendered(t *testing.T) {
	p := deepHugeStackProfiler(t, "ns::"+strings.Repeat("T", 8<<20))
	limit := maxFrameNameBytes + len("...")

	for _, wp := range p.Snapshot(context.Background()) {
		for _, f := range wp.Frames {
			if len(f.Frame) > limit {
				t.Fatalf("snapshot frame holds %d bytes, want at most %d", len(f.Frame), limit)
			}
		}
	}
	for _, ws := range p.Stacks(context.Background(), StackSelection{}) {
		for _, s := range ws.Stacks {
			for _, f := range s.Frames {
				if len(f) > limit || !strings.HasPrefix(f, "ns::TTT") {
					t.Fatalf("stack frame = %d bytes %.12q, want a cut name of at most %d bytes", len(f), f, limit)
				}
			}
		}
	}
}

func TestAFullDepthStackOfHugeNamesStaysMergeable(t *testing.T) {
	p := deepHugeStackProfiler(t, strings.Repeat("T", 8<<20))
	var out bytes.Buffer
	if err := WriteFolded(&out, p.Stacks(context.Background(), StackSelection{})); err != nil {
		t.Fatalf("WriteFolded: %v", err)
	}
	if out.Len() > maxFoldedLineBytes {
		t.Fatalf("folded line is %d bytes, over the %d ParseFolded accepts", out.Len(), maxFoldedLineBytes)
	}
	merged, err := ParseFolded(&out)
	if err != nil {
		t.Fatalf("ParseFolded: %v", err)
	}
	if len(merged) != 1 || len(merged[0].Stacks) != 1 || len(merged[0].Stacks[0].Frames) != config.MaxStackDepth {
		t.Fatalf("merged = %+v, want one stack of %d frames", len(merged), config.MaxStackDepth)
	}
}

func TestShortFrameNamesAreKeptWhole(t *testing.T) {
	p := NewContinuousProfiler(namingFactory(&namingResolver{}), nil)
	if err := p.Export(context.Background(), []*events.Event{schedSample("shop", "checkout", 1, 0x100)}); err != nil {
		t.Fatalf("Export: %v", err)
	}
	got := p.Snapshot(context.Background())
	if len(got) != 1 || len(got[0].Frames) != 1 || got[0].Frames[0].Frame != "fn_100" {
		t.Fatalf("snapshot = %+v, want fn_100 unchanged", got)
	}
}

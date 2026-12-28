package profiling

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func wideWorkload(name string, stacks, width int) WorkloadStacks {
	ws := WorkloadStacks{Namespace: "shop", Workload: name}
	for i := 0; i < stacks; i++ {
		ws.Stacks = append(ws.Stacks, NamedStack{Frames: []string{fmt.Sprintf("%d", i), strings.Repeat("é", width/2)}, Count: stacks - i})
	}
	return ws
}

func foldedSize(t *testing.T, profiles []WorkloadStacks) int {
	t.Helper()
	var b bytes.Buffer
	if err := WriteFolded(&b, profiles); err != nil {
		t.Fatal(err)
	}
	return b.Len()
}

func totalSamples(ws WorkloadStacks) int {
	n := 0
	for _, s := range ws.Stacks {
		n += s.Count
	}
	return n
}

func TestFoldedTextStaysWithinItsLimit(t *testing.T) {
	big, small := wideWorkload("big", 500, 4000), wideWorkload("small", 3, 10)
	const limit = 200 << 10
	got := LimitFolded([]WorkloadStacks{big, small}, limit)

	if size := foldedSize(t, got); size > limit || size < limit*8/10 {
		t.Fatalf("folded text is %d bytes, want close to and within %d", size, limit)
	}
	if len(got[1].Stacks) != 3 {
		t.Errorf("small workload kept %d of 3 stacks", len(got[1].Stacks))
	}
	last := got[0].Stacks[len(got[0].Stacks)-1]
	if last.Frames[0] != OmittedStacksFrame || got[0].Stacks[0].Count != 500 {
		t.Errorf("kept %+v ... %+v, want the busiest stacks and an omitted frame", got[0].Stacks[0].Count, last)
	}
	if totalSamples(got[0]) != totalSamples(big) {
		t.Errorf("samples = %d, want %d", totalSamples(got[0]), totalSamples(big))
	}
	if len(big.Stacks) != 500 || big.Stacks[499].Frames[0] == OmittedStacksFrame {
		t.Error("the input was changed")
	}
}

func TestFoldedTextWithinTheLimitIsLeftWhole(t *testing.T) {
	in := []WorkloadStacks{wideWorkload("w", 20, 100)}
	if got := LimitFolded(in, MaxFoldedBytes); len(got[0].Stacks) != 20 {
		t.Fatalf("kept %d of 20 stacks", len(got[0].Stacks))
	}
}

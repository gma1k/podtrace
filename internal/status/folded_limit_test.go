package status

import (
	"testing"

	"github.com/gma1k/podtrace/internal/profiling"
)

func TestAnAgentsFoldedTextFitsTheResponseLimit(t *testing.T) {
	if profiling.MaxFoldedBytes+(1<<20) > MaxResponseBytes {
		t.Fatalf("an agent may serve %d bytes of folded text, the status command reads %d", profiling.MaxFoldedBytes, MaxResponseBytes)
	}
}

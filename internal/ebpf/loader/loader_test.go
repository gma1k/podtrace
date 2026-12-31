package loader

import (
	"testing"

	"github.com/gma1k/podtrace/internal/config"
)

func TestLoadPodtrace_ExplicitPathIsStrict(t *testing.T) {
	originalPath := config.BPFObjectPath
	defer func() { config.BPFObjectPath = originalPath }()

	config.BPFObjectPath = "/nonexistent/path/to/bpf.o"
	spec, err := LoadPodtrace()
	if err == nil {
		t.Fatalf("expected error for explicit non-existent path, got nil")
	}
	if spec != nil {
		t.Fatalf("expected nil spec on error, got non-nil")
	}
}

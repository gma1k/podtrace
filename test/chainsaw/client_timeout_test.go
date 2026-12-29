package chainsaw

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var clientLoopRequest = regexp.MustCompile(`(?m)^\s+curl [^\n]*-o /dev/null [^\n]*https?://[^\n]*\|\| true$`)

func TestEveryClientLoopGivesUpOnAHungRequest(t *testing.T) {
	requests := 0
	for _, name := range discoverTests(t) {
		files, err := filepath.Glob(filepath.Join(testsDir, name, "*.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range files {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, request := range clientLoopRequest.FindAllString(string(raw), -1) {
				requests++
				if !strings.Contains(request, "--max-time") {
					t.Errorf("%s: %q has no --max-time; a request sent before the Service is routed hangs for "+
						"minutes and the workload produces no traffic", path, strings.TrimSpace(request))
				}
			}
		}
	}
	if requests == 0 {
		t.Fatal("found no client loop")
	}
}

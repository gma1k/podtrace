package chainsaw

import (
	"os/exec"
	"testing"
)

func TestTheOTLPSinkKeepsSignalsApart(t *testing.T) {
	cmd := exec.Command("go", "test", "-count=1", ".")
	cmd.Dir = "tests/otlp-sink/workload"
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

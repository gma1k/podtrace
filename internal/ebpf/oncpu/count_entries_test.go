package oncpu

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTheCountsMapHoldsOneDrainOfEveryCPUsSamples(t *testing.T) {
	for _, tc := range []struct {
		cpus int
		want uint32
	}{
		{-1, MinCountEntries},
		{0, MinCountEntries},
		{8, MinCountEntries},
		{44, MinCountEntries},
		{45, 33412},
		{96, 71280},
		{353, 262102},
		{354, MaxCountEntries},
		{4096, MaxCountEntries},
	} {
		if got := CountEntriesFor(tc.cpus); got != tc.want {
			t.Errorf("CountEntriesFor(%d) = %d, want %d", tc.cpus, got, tc.want)
		}
	}
}

func TestOnlineCPUCountReadsTheKernelsOnlineList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "online")
	if err := os.WriteFile(path, []byte("0-3,8,10-11\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := onlineCPUsPath
	t.Cleanup(func() { onlineCPUsPath = orig })

	onlineCPUsPath = path
	if n, err := OnlineCPUCount(); err != nil || n != 7 {
		t.Errorf("OnlineCPUCount() = %d, %v, want 7", n, err)
	}
	onlineCPUsPath = filepath.Join(t.TempDir(), "missing")
	if _, err := OnlineCPUCount(); err == nil {
		t.Error("a missing online list was not reported")
	}
}

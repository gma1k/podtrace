//go:build linux

package probes

import "testing"

func TestAGoBinaryWithoutDWARFNeedsProbesForEveryProcess(t *testing.T) {
	goLayoutProcOf(t, goSectionsWithoutDWARF(), 4400)
	if !ProcessScopedProbesNeeded(4400) {
		t.Error("a Go binary without DWARF has layout sites per process and needs probes for each one")
	}
}

func TestABinaryWithItsOwnDWARFAndNoDebugFileNeedsNoProbesPerProcess(t *testing.T) {
	goLayoutProc(t, 4401)
	if ProcessScopedProbesNeeded(4401) {
		t.Error("a binary its first process covers was judged to need probes for every process")
	}
	if ProcessScopedProbesNeeded(0) {
		t.Error("a host-wide target was judged to need process-scoped probes")
	}
}

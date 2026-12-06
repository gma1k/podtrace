//go:build linux

package oncpu

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestTheBuildIDFlagIsTheKernels(t *testing.T) {
	if BuildIDStackFlags != unix.BPF_F_STACK_BUILD_ID {
		t.Errorf("BuildIDStackFlags = %#x, want %#x", BuildIDStackFlags, unix.BPF_F_STACK_BUILD_ID)
	}
}

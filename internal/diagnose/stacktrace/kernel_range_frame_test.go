package stacktrace

import (
	"context"
	"testing"
)

func TestIsKernelAddress(t *testing.T) {
	tests := map[uint64]bool{
		0x7fff12345678:     false,
		0x7fffffffffff:     false,
		0xffff7fffffffffff: false,
		0xffff800000000000: true,
		0xffffffff81000000: true,
		0x0:                false,
	}
	for addr, want := range tests {
		if got := IsKernelAddress(addr); got != want {
			t.Errorf("IsKernelAddress(0x%x) = %v, want %v", addr, got, want)
		}
	}
}

func TestAKernelRangeUserFrameIsMarkedInvalidWithoutLookingAtTheProcess(t *testing.T) {
	swapProcessIdentity(t, func(uint32) (uint64, bool) {
		t.Fatal("cgroup looked up for a frame that cannot be a return address")
		return 0, false
	}, func(uint32) (uint64, bool) {
		t.Fatal("start time looked up for a frame that cannot be a return address")
		return 0, false
	})
	r := NewResolver()
	got := r.ResolveFrame(context.Background(), Origin{PID: 1, CgroupID: 7, AtNS: 1}, 0xffffffff81000010)
	if got != "[invalid user frame 0xffffffff81000010]" {
		t.Fatalf("ResolveFrame = %q", got)
	}
}

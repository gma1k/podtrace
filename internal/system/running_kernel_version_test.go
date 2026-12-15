package system

import (
	"errors"
	"testing"
)

func TestRunningKernelVersionReportsTheParsedKernel(t *testing.T) {
	orig := runningKernelVersion
	t.Cleanup(func() { runningKernelVersion = orig })

	runningKernelVersion = func() (KernelVersion, error) { return KernelVersion{Major: 6, Minor: 12, Patch: 3}, nil }
	if got, err := RunningKernelVersion(); err != nil || got != (KernelVersion{Major: 6, Minor: 12, Patch: 3}) {
		t.Errorf("RunningKernelVersion() = %v, %v", got, err)
	}
	runningKernelVersion = func() (KernelVersion, error) { return KernelVersion{}, errors.New("no /proc") }
	if _, err := RunningKernelVersion(); err == nil {
		t.Error("a failed read was swallowed")
	}
}

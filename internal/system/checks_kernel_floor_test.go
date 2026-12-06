package system

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

func withKernel(t *testing.T, version KernelVersion, versionErr, probe error) *int {
	t.Helper()
	probes := new(int)
	savedVersion, savedProbe := runningKernelVersion, probeAttachCookie
	t.Cleanup(func() { runningKernelVersion, probeAttachCookie = savedVersion, savedProbe })
	runningKernelVersion = func() (KernelVersion, error) { return version, versionErr }
	probeAttachCookie = func() error {
		*probes++
		return probe
	}
	return probes
}

func TestKernelsBelowTheFloorWithoutAttachCookieAreRefused(t *testing.T) {
	notSupported := fmt.Errorf("probe: %w", ebpf.ErrNotSupported)
	for _, kv := range []KernelVersion{{Major: 5, Minor: 8}, {Major: 5, Minor: 14, Patch: 21}, {Major: 4, Minor: 18}} {
		withKernel(t, kv, nil, notSupported)
		err := CheckRequirements()
		if err == nil || !strings.Contains(err.Error(), "5.15+") || !strings.Contains(err.Error(), kv.String()) {
			t.Errorf("%s: CheckRequirements = %v, want the 5.15 floor named", kv, err)
		}
	}
}

func TestKernelsAtOrAboveTheFloorAreNotProbed(t *testing.T) {
	for _, kv := range []KernelVersion{{Major: 5, Minor: 15}, {Major: 6, Minor: 1}, {Major: 7, Minor: 0}} {
		probes := withKernel(t, kv, nil, ebpf.ErrNotSupported)
		if err := checkKernelFloor(kv); err != nil {
			t.Errorf("%s: checkKernelFloor = %v, want accepted", kv, err)
		}
		if *probes != 0 {
			t.Errorf("%s: probed %d times, want the version alone to decide", kv, *probes)
		}
	}
}

func TestABackportedAttachCookieLetsAnOlderKernelThrough(t *testing.T) {
	kv := KernelVersion{Major: 5, Minor: 14}
	probes := withKernel(t, kv, nil, nil)
	if err := checkKernelFloor(kv); err != nil {
		t.Fatalf("checkKernelFloor = %v, want a RHEL 9 style backport accepted", err)
	}
	if *probes != 1 {
		t.Fatalf("probed %d times, want once", *probes)
	}
}

func TestAnInconclusiveAttachCookieProbeLeavesTheVerdictToTheLoad(t *testing.T) {
	kv := KernelVersion{Major: 5, Minor: 14}
	withKernel(t, kv, nil, errors.New("operation not permitted"))
	if err := checkKernelFloor(kv); err != nil {
		t.Fatalf("checkKernelFloor = %v, want an inconclusive probe not to block", err)
	}
}

func TestAnUnreadableKernelVersionIsNotProbed(t *testing.T) {
	probes := withKernel(t, KernelVersion{}, errors.New("read /proc/version: denied"), ebpf.ErrNotSupported)
	if err := CheckRequirements(); err != nil {
		t.Fatalf("CheckRequirements = %v, want best effort on an unreadable version", err)
	}
	if *probes != 0 {
		t.Fatalf("probed %d times, want none", *probes)
	}
}

func TestTheAttachCookieProbeDoesNotDenyItOnAKernelAboveTheFloor(t *testing.T) {
	kv, err := parseKernelVersion()
	if err != nil || !kv.AtLeast(minKernelMajor, minKernelMinor) {
		t.Skipf("running kernel %v below the floor or unreadable: %v", kv, err)
	}
	if err := probeAttachCookie(); errors.Is(err, ebpf.ErrNotSupported) {
		t.Fatalf("kernel %s has the attach cookie, the probe says %v", kv, err)
	}
}

func TestAKernelWithoutBTFOnlyWarns(t *testing.T) {
	withKernel(t, KernelVersion{Major: 6, Minor: 12}, nil, nil)
	saved := btfAvailable
	t.Cleanup(func() { btfAvailable = saved })
	btfAvailable = func() bool { return false }
	if err := CheckRequirements(); err != nil {
		t.Fatalf("CheckRequirements = %v, want a missing BTF to warn, not refuse", err)
	}
}

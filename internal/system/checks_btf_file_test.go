package system

import (
	"testing"

	"github.com/gma1k/podtrace/internal/config"
)

func TestASuppliedBTFFileReplacesTheHostBTFCheck(t *testing.T) {
	withKernel(t, KernelVersion{Major: 6, Minor: 12}, nil, nil)
	savedCheck, savedPath := btfAvailable, config.BTFFilePath
	t.Cleanup(func() { btfAvailable, config.BTFFilePath = savedCheck, savedPath })

	checked := 0
	btfAvailable = func() bool { checked++; return true }

	config.BTFFilePath = "/etc/podtrace/btf/vmlinux.btf"
	if err := CheckRequirements(); err != nil {
		t.Fatalf("CheckRequirements = %v", err)
	}
	if checked != 0 {
		t.Error("host BTF was checked although a file replaces it; the warning would send the reader after the wrong thing")
	}

	config.BTFFilePath = ""
	if err := CheckRequirements(); err != nil {
		t.Fatalf("CheckRequirements = %v", err)
	}
	if checked != 1 {
		t.Errorf("host BTF checked %d times without a file, want once", checked)
	}
}

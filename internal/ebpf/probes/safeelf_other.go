//go:build !linux

package probes

import (
	"debug/elf"
	"errors"
	"os"

	"github.com/gma1k/podtrace/internal/ebpf/safeelf"
)

func openELFWithinRoot(_, _ string) (*safeelf.File, error) {
	return nil, errors.New("openELFWithinRoot: unsupported on this platform")
}

func openVerifiedELFWithinRoot(_, _ string, _ func(*os.File, os.FileInfo, *elf.File) bool) (*safeelf.File, error) {
	return nil, errors.New("openVerifiedELFWithinRoot: unsupported on this platform")
}

func confirmWithinRoot(_, _, hostPath string) bool {
	fi, err := os.Stat(hostPath)
	return err == nil && fi.Mode().IsRegular()
}

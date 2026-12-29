package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/config"
)

func TestDiagnoseEnvWarnsOnlyWhenNoBTFIsAvailable(t *testing.T) {
	savedHost, savedFile := hostBTFPath, config.BTFFilePath
	t.Cleanup(func() { hostBTFPath, config.BTFFilePath = savedHost, savedFile })
	hostBTFPath = filepath.Join(t.TempDir(), "vmlinux")

	for name, tc := range map[string]struct {
		file  string
		warns bool
	}{
		"no host BTF and no file": {"", true},
		"a file replaces it":      {"/etc/podtrace/btf/vmlinux.btf", false},
	} {
		t.Run(name, func(t *testing.T) {
			config.BTFFilePath = tc.file
			report := collectEnvReport()
			warned := slices.ContainsFunc(report.Warnings, func(w string) bool {
				return strings.Contains(w, "cannot load without BTF")
			})
			if warned != tc.warns {
				t.Errorf("warned = %v, want %v: %q", warned, tc.warns, report.Warnings)
			}
		})
	}
}

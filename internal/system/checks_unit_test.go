package system

import (
	"os"
	"testing"
)

func TestSelinuxEnforcing_SkipEnv(t *testing.T) {
	t.Setenv("PODTRACE_SKIP_SELINUX_CHECK", "1")

	enforcing, how := selinuxEnforcing()
	if enforcing {
		t.Errorf("selinuxEnforcing() = (%v, %q), want (false, \"\") when skip env set", enforcing, how)
	}
	if how != "" {
		t.Errorf("selinuxEnforcing() source = %q, want empty when skip env set", how)
	}
}

func TestSelinuxEnforcing_Default(t *testing.T) {
	if err := os.Unsetenv("PODTRACE_SKIP_SELINUX_CHECK"); err != nil {
		t.Fatalf("unset PODTRACE_SKIP_SELINUX_CHECK: %v", err)
	}

	enforcing, how := selinuxEnforcing()
	if enforcing && how == "" {
		t.Errorf("selinuxEnforcing() reported enforcing with empty source")
	}
	if !enforcing && how != "" {
		t.Errorf("selinuxEnforcing() reported not-enforcing but non-empty source %q", how)
	}
	t.Logf("selinuxEnforcing() = (%v, %q) on this host", enforcing, how)
}

func TestCheckRequirements(t *testing.T) {
	if err := CheckRequirements(); err != nil {
		t.Logf("CheckRequirements() returned error (unexpected on a modern kernel): %v", err)
	}
}

// Package bpftest decides what a test does when the host cannot run it.
package bpftest

import (
	"os"
	"testing"
)

// RequireEnv makes a missing BPF prerequisite fail the test when set to "1".
const RequireEnv = "PODTRACE_REQUIRE_BPF_TESTS"

// SkipUnlessRequired skips the test, or fails it when RequireEnv is set.
func SkipUnlessRequired(t testing.TB, format string, args ...any) {
	t.Helper()
	if os.Getenv(RequireEnv) == "1" {
		t.Fatalf(RequireEnv+" is set: "+format, args...)
	}
	t.Skipf(format, args...)
}

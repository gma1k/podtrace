package main

import (
	"strings"
	"testing"
)

func TestNotHealthyErrorPrintsProblemsAsInertText(t *testing.T) {
	err := notHealthyError([]string{"agent on node-a: \x1b]0;owned\x07 refused", "line\nbreak"})
	got := err.Error()
	if strings.ContainsAny(got, "\x1b\x07\n") {
		t.Fatalf("error = %q, want control characters and newlines neutralised", got)
	}
	if !strings.HasPrefix(got, "podtrace is not healthy: agent on node-a: ") || !strings.HasSuffix(got, "; line break") {
		t.Fatalf("error = %q, want every problem kept in order", got)
	}
}

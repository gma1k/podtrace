package validation

import (
	"strings"
	"testing"
)

func TestProcessNameIsCappedAtTheLongestFileName(t *testing.T) {
	got := SanitizeProcessName(strings.Repeat("A", 131071))
	if len(got) != MaxProcessNameLength {
		t.Fatalf("len = %d, want %d", len(got), MaxProcessNameLength)
	}
}

func TestProcessNameAtTheCapIsKeptWhole(t *testing.T) {
	name := strings.Repeat("b", MaxProcessNameLength)
	if got := SanitizeProcessName(name); got != name {
		t.Errorf("a %d-byte name was changed to %d bytes", len(name), len(got))
	}
}

func TestProcessNameCapCountsOnlyKeptBytes(t *testing.T) {
	name := strings.Repeat("\x01é", 400) + "worker"
	if got := SanitizeProcessName(name); got != "worker" {
		t.Errorf("SanitizeProcessName = %q, want the printable tail kept", got)
	}
}

func TestProcessNameCutAtTheCapHasNoTrailingSpace(t *testing.T) {
	name := strings.Repeat("c", MaxProcessNameLength-1) + " tail"
	got := SanitizeProcessName(name)
	if got != strings.Repeat("c", MaxProcessNameLength-1) {
		t.Errorf("SanitizeProcessName = %q (len %d), want the cut without its trailing space", got[len(got)-3:], len(got))
	}
}

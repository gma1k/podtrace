package events

import (
	"testing"
	"unicode/utf8"
)

func TestBoundFieldKeepsCleanValuesAsTheyAre(t *testing.T) {
	if got := BoundField("GET", 16); got != "GET" {
		t.Fatalf("BoundField = %q", got)
	}
}

func TestBoundFieldReplacesControlCharacters(t *testing.T) {
	if got := BoundField("a\x00b\x7fc\td\r\ne", 64); got != "a b c d  e" {
		t.Fatalf("BoundField = %q, want control characters replaced", got)
	}
}

func TestBoundFieldCutsOnARuneBoundary(t *testing.T) {
	if got := BoundField("héllo wörld", 6); got != "hé..." || !utf8.ValidString(got) {
		t.Fatalf("BoundField = %q, want a rune-safe cut", got)
	}
}

func TestHasControl(t *testing.T) {
	for s, want := range map[string]bool{"": false, "abc é": false, "a\nb": true, "\x7f": true, "\x1f": true} {
		if got := HasControl(s); got != want {
			t.Errorf("HasControl(%q) = %v, want %v", s, got, want)
		}
	}
}

package sanitize

import "testing"

func TestTerminal_VariationSelectorThatSelectsNothingIsReplaced(t *testing.T) {
	for in, want := range map[string]string{
		"ngi\ufe00nx":        "ngi\ufffdnx",
		"\ufe0fnginx":        "\ufffdnginx",
		"nginx\U000e0100":    "nginx\ufffd",
		"\u2764\ufe0f\ufe0f": "\u2764\ufe0f\ufffd",
		"a\x01\ufe0f":        "a\ufffd\ufffd",
	} {
		if got := Terminal(in); got != want {
			t.Errorf("Terminal(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTerminal_VariationSelectorThatSelectsAPresentationStays(t *testing.T) {
	for _, in := range []string{
		"\u2764\ufe0f",
		"\u2764\ufe0e",
		"\u845b\U000e0100",
		"1\ufe0f\u20e3",
		"#\ufe0f\u20e3",
		"*\ufe0f\u20e3",
	} {
		if got := Terminal(in); got != in {
			t.Errorf("Terminal(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestTerminal_AKeycapNeedsItsMark(t *testing.T) {
	for in, want := range map[string]string{
		"1\ufe0f":       "1\ufffd",
		"a\ufe0f\u20e3": "a\ufffd\u20e3",
		"1\ufe0e\u20e3": "1\ufffd\u20e3",
	} {
		if got := Terminal(in); got != want {
			t.Errorf("Terminal(%q) = %q, want %q", in, got, want)
		}
	}
}

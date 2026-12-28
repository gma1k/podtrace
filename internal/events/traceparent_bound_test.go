package events

import (
	"strings"
	"testing"
)

func TestBoundTraceparent(t *testing.T) {
	fields := "-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	long := "-" + strings.Repeat("x", 40)
	for _, tt := range []struct{ name, in, want string }{
		{"version 00", "00" + fields, "00" + fields},
		{"later version with room for its extra field", "01" + fields + "-ab", "01" + fields + "-ab"},
		{"later version with a long extra field", "01" + fields + long, "01" + fields},
		{"control character past the cut", "01" + fields + long + "\n", "01" + fields},
		{"version 00 with extra fields", "00" + fields + long, ""},
		{"overlong flags", "01" + fields + "0" + long, ""},
		{"overlong without fields", strings.Repeat("a", 80), ""},
		{"control character", "00" + fields[:20] + "\n", ""},
		{"empty", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := BoundTraceparent(tt.in); got != tt.want {
				t.Fatalf("BoundTraceparent(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

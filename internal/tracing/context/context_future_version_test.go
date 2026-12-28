package context

import "testing"

func TestALaterTraceparentVersionIsReadByItsFirstFourFields(t *testing.T) {
	const fields = "4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	for _, header := range []string{"01-" + fields, "cc-" + fields + "-what-the-future-holds", "fe-" + fields + "-"} {
		tc, err := ParseW3CTraceParent(header)
		if err != nil {
			t.Fatalf("ParseW3CTraceParent(%q): %v", header, err)
		}
		if tc.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || tc.ParentSpanID != "00f067aa0ba902b7" || !tc.IsSampled() {
			t.Fatalf("ParseW3CTraceParent(%q) = %+v", header, tc)
		}
	}
}

func TestMalformedTraceparentVersionsAreRejected(t *testing.T) {
	const fields = "4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	for _, header := range []string{
		"00-" + fields + "-extra",
		"00-" + fields + "-",
		"ff-" + fields,
		"0-" + fields,
		"001-" + fields,
		"0G-" + fields,
		"0A-" + fields,
		"01-" + fields + "ab",
		"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
	} {
		if tc, err := ParseW3CTraceParent(header); err == nil {
			t.Errorf("ParseW3CTraceParent(%q) = %+v, want an error", header, tc)
		}
	}
}

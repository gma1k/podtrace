package sanitize

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateKeepsShortText(t *testing.T) {
	if got := Truncate("short", 10); got != "short" {
		t.Errorf("Truncate = %q, want unchanged", got)
	}
	if got := Truncate("exact", 5); got != "exact" {
		t.Errorf("Truncate = %q, want unchanged at the limit", got)
	}
}

func TestTruncateCutsOnARuneBoundary(t *testing.T) {
	got := Truncate("ab€cd", 4)
	if got != "ab..." {
		t.Errorf("Truncate = %q, want the partial rune dropped", got)
	}
	if !utf8.ValidString(got) {
		t.Errorf("Truncate returned invalid UTF-8: %q", got)
	}
}

func TestTruncateNegativeLimitKeepsOnlyTheMark(t *testing.T) {
	if got := Truncate("abc", -1); got != "..." {
		t.Errorf("Truncate = %q, want only the mark", got)
	}
}

func TestExportErrorTextBoundsAPartialSuccessMessage(t *testing.T) {
	msg := "OTLP partial success: " + strings.Repeat("x", 4<<20) + " (1 metric data points rejected)"
	got := ExportErrorText(msg, nil, 512)
	if len(got) > 512+len("...") {
		t.Fatalf("ExportErrorText kept %d bytes, want at most %d", len(got), 512+len("..."))
	}
	if !strings.HasPrefix(got, "OTLP partial success: xxx") {
		t.Errorf("ExportErrorText = %.60q, want the start of the message kept", got)
	}
}

func TestExportErrorTextRedactsWithholdsAndRepairs(t *testing.T) {
	redact := func(s string) string { return strings.ReplaceAll(s, "?key=abc", "?REDACTED") }
	got := ExportErrorText("send to http://x/v1?key=abc: 404 (body: secret)\xff", redact, 300)
	if got != "send to http://x/v1?REDACTED: 404 (response body withheld)" {
		t.Errorf("ExportErrorText = %q", got)
	}
}

func TestExportErrorTextRemovesInvalidBytesBeforeTheCut(t *testing.T) {
	got := ExportErrorText("a\xffb", nil, 300)
	if got != "ab" {
		t.Errorf("ExportErrorText = %q, want invalid bytes removed", got)
	}
}

package reportsink

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func reportOf(size int) string {
	const line = "a finding about this pod, one line long\n"
	return strings.Repeat(line, size/len(line)+1)[:size]
}

func totalBytes[V ~string | ~[]byte](data map[string]V) int {
	total := 0
	for _, value := range data {
		total += len(value)
	}
	return total
}

func TestIsReportKey(t *testing.T) {
	for key, want := range map[string]bool{
		"report.txt":        true,
		"report-node-a.txt": true,
		"report-.txt":       false,
		"report-node-a":     false,
		"notes.txt":         false,
	} {
		if got := IsReportKey(key); got != want {
			t.Errorf("IsReportKey(%q) = %v, want %v", key, got, want)
		}
	}
}

func TestFitLeavesReportsThatFitAlone(t *testing.T) {
	data := map[string]string{"report-a.txt": reportOf(MaxObjectBytes / 2), "report-b.txt": reportOf(MaxObjectBytes / 2)}
	if got := Fit(data, 0); got != nil || totalBytes(data) != MaxObjectBytes {
		t.Fatalf("shortened %v to %d bytes, want an exact fit untouched", got, totalBytes(data))
	}
}

func TestFitShortensOnlyTheLongestReports(t *testing.T) {
	short := reportOf(100_000)
	data := map[string]string{
		"report-a.txt": reportOf(900_000),
		"report-b.txt": short,
		"report-c.txt": reportOf(700_000),
	}
	got := Fit(data, 0)
	if !slices.Equal(got, []string{"report-a.txt", "report-c.txt"}) {
		t.Fatalf("shortened %v, want the two long reports", got)
	}
	if data["report-b.txt"] != short {
		t.Error("a short report was cut")
	}
	if total := totalBytes(data); total > MaxObjectBytes || total < MaxObjectBytes-1024 {
		t.Errorf("total = %d, want just under %d", total, MaxObjectBytes)
	}
	for _, key := range got {
		if !strings.HasSuffix(data[key], truncationNote) {
			t.Errorf("%s does not say it was cut", key)
		}
	}
}

func TestFitCountsWhatElseTheObjectHolds(t *testing.T) {
	notes := reportOf(300_000)
	data := map[string][]byte{"notes": []byte(notes), "report.txt": []byte(reportOf(900_000))}
	if got := Fit(data, 200_000); !slices.Equal(got, []string{"report.txt"}) {
		t.Fatalf("shortened %v, want report.txt", got)
	}
	if string(data["notes"]) != notes {
		t.Error("an entry that is not a report was changed")
	}
	if total := totalBytes(data) + 200_000; total > MaxObjectBytes {
		t.Errorf("total = %d, want at most %d", total, MaxObjectBytes)
	}
}

func TestFitLeavesAnObjectWithNoRoomToTheAPIServer(t *testing.T) {
	report := reportOf(10_000)
	data := map[string]string{"report.txt": report}
	if got := Fit(data, MaxObjectBytes-100); got != nil || data["report.txt"] != report {
		t.Fatalf("shortened %v, want the report untouched", got)
	}
}

func TestFitCanShortenAReportAgain(t *testing.T) {
	data := map[string]string{"report-a.txt": reportOf(MaxObjectBytes + 1)}
	Fit(data, 0)
	data["report-b.txt"] = reportOf(MaxObjectBytes)
	Fit(data, 0)
	if total := totalBytes(data); total > MaxObjectBytes {
		t.Fatalf("total = %d, want at most %d", total, MaxObjectBytes)
	}
	if n := strings.Count(data["report-a.txt"], "[report truncated"); n != 1 {
		t.Errorf("the truncation note appears %d times, want once", n)
	}
}

func TestFitKeepsMultiByteTextValid(t *testing.T) {
	data := map[string]string{"report.txt": "x" + strings.Repeat("é", MaxObjectBytes)}
	Fit(data, 0)
	if !utf8.ValidString(data["report.txt"]) {
		t.Error("truncation split a multi-byte character")
	}
}

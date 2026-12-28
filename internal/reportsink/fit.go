// Package reportsink holds what every writer of session reports shares: how
// their data keys look and how they fit in one ConfigMap or Secret.
package reportsink

import (
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// MaxObjectBytes is how much data the API server accepts in one ConfigMap or
// Secret.
const MaxObjectBytes = corev1.MaxSecretSize

// minReportBytes is the shortest report worth keeping. An object with less
// room than that per report is left alone, so the API server's own error
// names the problem.
const minReportBytes = 4 * 1024

const truncationNote = "\n[report truncated: the reports in this object together exceed the 1 MiB " +
	"Kubernetes allows; use spec.reportRef.objectStore, or trace fewer pods per session, for the full report]\n"

// IsReportKey reports whether a data key is one session reports are written
// under: report.txt or report-<node>.txt.
func IsReportKey(key string) bool {
	if key == "report.txt" {
		return true
	}
	node, ok := strings.CutPrefix(key, "report-")
	if !ok {
		return false
	}
	node, ok = strings.CutSuffix(node, ".txt")
	return ok && node != ""
}

// Fit shortens the reports in data so that, with otherBytes held elsewhere in
// the same object, the total stays within MaxObjectBytes.
func Fit[V ~string | ~[]byte](data map[string]V, otherBytes int) []string {
	room := MaxObjectBytes - otherBytes
	var lengths []int
	total := 0
	for key, value := range data {
		if !IsReportKey(key) {
			room -= len(value)
			continue
		}
		lengths = append(lengths, len(value))
		total += len(value)
	}
	if total <= room {
		return nil
	}
	limit := commonLimit(lengths, room)
	if limit < minReportBytes {
		return nil
	}
	var shortened []string
	for key, value := range data {
		if IsReportKey(key) && len(value) > limit {
			data[key] = V(truncate(string(value), limit))
			shortened = append(shortened, key)
		}
	}
	slices.Sort(shortened)
	return shortened
}

// commonLimit is the greatest length such that reports cut to it fit in room
// together.
func commonLimit(lengths []int, room int) int {
	slices.Sort(lengths)
	limit := 0
	for i, length := range lengths {
		limit = room / (len(lengths) - i)
		if length > limit {
			break
		}
		room -= length
	}
	return limit
}

// truncate keeps the start of a report, whole lines where it has any, and
// says it was cut.
func truncate(report string, limit int) string {
	head := strings.ToValidUTF8(report[:limit-len(truncationNote)], "")
	if end := strings.LastIndexByte(head, '\n'); end > 0 {
		head = head[:end]
	}
	return head + truncationNote
}

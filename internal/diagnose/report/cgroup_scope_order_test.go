package report

import (
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func TestCgroupsSeenEquallyOftenAreRankedByID(t *testing.T) {
	var evs []*events.Event
	for id := uint64(20); id > 0; id-- {
		evs = append(evs, &events.Event{Type: events.EventTCPSend, CgroupID: id})
	}
	for range 20 {
		got := GenerateCgroupScopeSection(&mockDiagnostician{events: evs})
		one, two, three := strings.Index(got, "- 1: 1 events"), strings.Index(got, "- 2: 1 events"), strings.Index(got, "- 3: 1 events")
		if one < 0 || two < one || three < two {
			t.Fatalf("want cgroups 1, 2 and 3:\n%s", got)
		}
	}
}

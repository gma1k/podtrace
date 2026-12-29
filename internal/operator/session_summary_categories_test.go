package operator

import (
	"encoding/json"
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func TestEveryFilterCategoryReachesTheSessionSummary(t *testing.T) {
	for _, category := range events.FilterCategories() {
		var s sessionSummaryJSON
		if err := json.Unmarshal([]byte(`{"totalEvents":7,"`+category+`Events":7}`), &s); err != nil {
			t.Fatal(err)
		}
		got := aggregateSessionSummary(map[string]sessionSummaryJSON{"node-a": s})
		if got.EventsByFilter[category] != 7 || len(got.EventsByFilter) != 1 {
			t.Errorf("eventsByFilter = %v, want only %s: 7", got.EventsByFilter, category)
		}
	}
}

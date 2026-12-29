package main

import (
	"encoding/json"
	"testing"

	"github.com/gma1k/podtrace/internal/diagnose"
	"github.com/gma1k/podtrace/internal/events"
)

func TestEveryFilterCategoryIsCountedInTheTerminationSummary(t *testing.T) {
	for _, category := range events.FilterCategories() {
		d := diagnose.NewDiagnostician()
		d.AddEvent(&events.Event{Type: events.EventTypesInFilterCategory(category)[0]})
		d.Finish()
		raw, err := json.Marshal(computeSessionSummary(d, "node-a"))
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got[category+"Events"] != float64(1) {
			t.Errorf("summary %s has no %sEvents: 1", raw, category)
		}
	}
}

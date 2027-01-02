package agent

import (
	"context"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
	bundlepkg "github.com/gma1k/podtrace/pkg/exporter/bundle"
)

func TestOnlyAnUnansweredConnectSpanSaysSo(t *testing.T) {
	recorder := &recordingSpanExporter{}
	exporter, err := newSDKEventExporter("otlp", CRKey{"ns", "cr"}, &bundlepkg.Payload{Type: bundlepkg.TypeOTLP, Endpoint: "x:4318", Insecure: true}, recorder)
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(time.Now().UnixNano())
	if err := exporter.Export(context.Background(), []*events.Event{
		{Type: events.EventConnectResult, Timestamp: now, Target: "dropped", TCPState: events.ConnectResultUnanswered},
		{Type: events.EventConnectResult, Timestamp: now, Target: "accepted"},
		{Type: events.EventConnectResult, Timestamp: now, Target: "refused", Error: -111},
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := exporter.Close(ctx); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, span := range recorder.snapshot() {
		attributes := spanAttrSet(span)
		got[attributes["podtrace.event.target"]] = attributes["podtrace.connect.unanswered"]
	}
	if len(got) != 3 || got["dropped"] != "true" || got["accepted"] != "" || got["refused"] != "" {
		t.Errorf("podtrace.connect.unanswered by target = %v, want it on the dropped connection only", got)
	}
}

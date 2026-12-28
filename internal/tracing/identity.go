package tracing

import (
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/tracing/extractor"
)

// assignIdentity gives event the trace and span ids of the request it
// belongs to, reporting whether it found any.
func assignIdentity(event *events.Event, headers *extractor.HTTPExtractor, corr *correlationCache, synthesize bool) bool {
	correlatable := isCorrelatableL7(event)
	isResponse := event.Type == events.EventHTTPResp
	var key string
	if correlatable {
		key = correlationKey(event)
	}

	if correlatable && isResponse {
		if e, ok := corr.loadDelete(key); ok {
			event.TraceID = e.traceID
			event.ParentSpanID = e.parentSpanID
			event.SpanID = e.spanID
			event.TraceFlags = e.flags
			event.TraceState = e.state
			return true
		}
		if synthesize {
			synthesizeIdentity(event, key)
			return true
		}
	}

	if tc := headers.ExtractFromEvent(event); tc != nil {
		event.TraceID = tc.TraceID
		event.ParentSpanID = tc.ParentSpanID
		event.TraceFlags = tc.Flags
		event.TraceState = tc.State
		if !correlatable {
			event.SpanID = deriveSpanID(event.TraceID + event.ParentSpanID)
			return true
		}
		event.SpanID = deriveSpanID(key)
		if !isResponse {
			corr.store(key, correlationEntry{
				traceID:      event.TraceID,
				parentSpanID: event.ParentSpanID,
				spanID:       event.SpanID,
				flags:        event.TraceFlags,
				state:        event.TraceState,
				cgroup:       event.CgroupID,
			})
		}
		return true
	}

	if correlatable && synthesize {
		synthesizeIdentity(event, key)
		return true
	}
	return false
}

func synthesizeIdentity(event *events.Event, key string) {
	event.TraceID = deriveTraceID(key)
	event.SpanID = deriveSpanID(key)
}

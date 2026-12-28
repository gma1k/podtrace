package tracing

import (
	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/tracing/extractor"
)

type ContextEnricher struct {
	extractor  *extractor.HTTPExtractor
	corr       *correlationCache
	synthesize bool
}

// NewContextEnricher builds an enricher.
func NewContextEnricher() *ContextEnricher {
	return &ContextEnricher{
		extractor:  extractor.NewHTTPExtractor(),
		corr:       newCorrelationCache(config.MaxTraceContextCacheSize),
		synthesize: config.SynthesizeSpans,
	}
}

// Enrich populates TraceID, SpanID and the surrounding context on an event,
// reporting whether the event now carries a trace identity.
func (c *ContextEnricher) Enrich(event *events.Event) bool {
	if c == nil || event == nil {
		return false
	}
	return assignIdentity(event, c.extractor, c.corr, c.synthesize)
}

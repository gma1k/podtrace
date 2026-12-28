package tracing

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/gma1k/podtrace/internal/alerting"
	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/diagnose/tracker"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/logger"
	"github.com/gma1k/podtrace/internal/tracing/exporter"
	"github.com/gma1k/podtrace/internal/tracing/extractor"
	"github.com/gma1k/podtrace/internal/tracing/graph"
)

type Manager struct {
	enabled         bool
	extractor       *extractor.HTTPExtractor
	traceTracker    *tracker.TraceTracker
	otlpExporter    *exporter.OTLPExporter
	jaegerExporter  *exporter.JaegerExporter
	splunkExporter  *exporter.SplunkExporter
	datadogExporter *exporter.DataDogExporter
	zipkinExporter  *exporter.ZipkinExporter
	graphBuilder    *graph.GraphBuilder
	exportInterval  time.Duration
	cleanupInterval time.Duration
	synthesize      bool
	exportUnsampled bool
	corr            *correlationCache
	stopCh          chan struct{}
	stopOnce        sync.Once
	wg              sync.WaitGroup
	cancelLoops     context.CancelFunc

	exportSlotOnce sync.Once
	exportSlot     chan struct{}

	statsMu sync.Mutex
	stats   map[string]*ExporterStatus
}

// ExporterStatus is the delivery record of one exporter over the
// manager's lifetime: how many export batches it delivered, how many
// failed, and the last failure (URLs redacted).
type ExporterStatus struct {
	Exporter         string
	SucceededBatches int64
	FailedBatches    int64
	RejectedSpans    int64
	LastError        string
}

func NewManager() (*Manager, error) {
	if !config.TracingEnabled {
		return &Manager{enabled: false}, nil
	}

	extractor := extractor.NewHTTPExtractor()
	traceTracker := tracker.NewTraceTracker()
	graphBuilder := graph.NewGraphBuilder()

	var otlpExporter *exporter.OTLPExporter
	var jaegerExporter *exporter.JaegerExporter
	var splunkExporter *exporter.SplunkExporter
	var datadogExporter *exporter.DataDogExporter
	var zipkinExporter *exporter.ZipkinExporter
	var err error

	if config.OTLPEndpoint != "" {
		otlpExporter, err = exporter.NewOTLPExporter(config.OTLPEndpoint, config.TracingSampleRate)
		if err != nil {
			logger.Warn("Failed to create OTLP exporter", zap.Error(err))
		}
	}

	if config.JaegerEndpoint != "" {
		jaegerExporter, err = exporter.NewJaegerExporter(config.JaegerEndpoint, config.TracingSampleRate)
		if err != nil {
			logger.Warn("Failed to create Jaeger exporter", zap.Error(err))
		}
	}

	if config.SplunkEndpoint != "" {
		splunkExporter, err = exporter.NewSplunkExporter(config.SplunkEndpoint, config.SplunkToken, config.TracingSampleRate)
		if err != nil {
			logger.Warn("Failed to create Splunk exporter", zap.Error(err))
		}
	}

	if config.DataDogEndpoint != "" {
		datadogExporter, err = exporter.NewDataDogExporter(config.DataDogEndpoint, config.DataDogAPIKey, config.TracingSampleRate)
		if err != nil {
			logger.Warn("Failed to create DataDog exporter", zap.Error(err))
		}
	}

	if config.ZipkinEndpoint != "" {
		zipkinExporter, err = exporter.NewZipkinExporter(config.ZipkinEndpoint, config.TracingSampleRate)
		if err != nil {
			logger.Warn("Failed to create Zipkin exporter", zap.Error(err))
		}
	}

	return &Manager{
		enabled:         true,
		extractor:       extractor,
		traceTracker:    traceTracker,
		otlpExporter:    otlpExporter,
		jaegerExporter:  jaegerExporter,
		splunkExporter:  splunkExporter,
		datadogExporter: datadogExporter,
		zipkinExporter:  zipkinExporter,
		graphBuilder:    graphBuilder,
		exportInterval:  5 * time.Second,
		cleanupInterval: 1 * time.Minute,
		synthesize:      config.SynthesizeSpans,
		exportUnsampled: config.ExportUnsampledSpans,
		corr:            newCorrelationCache(config.MaxTraceContextCacheSize),
		stopCh:          make(chan struct{}),
	}, nil
}

func (m *Manager) ProcessEvent(event *events.Event, k8sContext interface{}) {
	if !m.enabled || event == nil {
		return
	}

	identified := assignIdentity(event, m.extractor, m.corr, m.synthesize)
	if identified || (!isCorrelatableL7(event) && event.TraceID != "") {
		m.traceTracker.ProcessEvent(event, k8sContext)
	}
}

func (m *Manager) Start(ctx context.Context) error {
	if !m.enabled {
		return nil
	}

	ctx, m.cancelLoops = context.WithCancel(ctx)
	m.wg.Add(2)
	go m.exportLoop(ctx)
	go m.cleanupLoop(ctx)

	return nil
}

func (m *Manager) exportLoop(ctx context.Context) {
	defer m.wg.Done()

	ticker := time.NewTicker(m.exportInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.exportTick(ctx)
		}
	}
}

// exportTick runs one periodic export under a deadline, so a collector
// that answers slowly cannot hold the export (and every other exporter
// waiting for its turn) for many intervals.
func (m *Manager) exportTick(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, m.exportTickTimeout())
	defer cancel()
	m.exportTraces(ctx, false)
}

// exportTickTimeout leaves room for a few requests at the exporter timeout,
// and never less than one export interval.
func (m *Manager) exportTickTimeout() time.Duration {
	return max(exportTickRequests*config.TracingExporterTimeout, m.exportInterval)
}

// exportTickRequests is how many request timeouts one periodic export may
// take.
const exportTickRequests = 3

func (m *Manager) cleanupLoop(ctx context.Context) {
	defer m.wg.Done()

	ticker := time.NewTicker(m.cleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.traceTracker.CleanupOldTraces(10 * time.Minute)
			m.corr.sweep(correlationMaxAge)
		}
	}
}

// exporterTarget pairs one configured exporter with the metadata its
// failure alert needs.
type exporterTarget struct {
	name            string
	endpoint        string
	export          func(context.Context, []*tracker.Trace) error
	recommendations []string
	suppressAlert   bool
}

func (m *Manager) exporterTargets() []exporterTarget {
	var out []exporterTarget
	if m.otlpExporter != nil {
		out = append(out, exporterTarget{
			name: "otlp", endpoint: config.OTLPEndpoint, export: m.otlpExporter.ExportTracesContext,
			recommendations: []string{"Check OTLP endpoint connectivity", "Verify endpoint configuration", "Check network connectivity"},
		})
	}
	if m.jaegerExporter != nil {
		out = append(out, exporterTarget{
			name: "jaeger", endpoint: config.JaegerEndpoint, export: m.jaegerExporter.ExportTracesContext,
			recommendations: []string{"Check Jaeger endpoint connectivity", "Verify endpoint configuration", "Check network connectivity"},
		})
	}
	if m.splunkExporter != nil {
		out = append(out, exporterTarget{
			name: "splunk", endpoint: config.SplunkEndpoint, export: m.splunkExporter.ExportTracesContext,
			recommendations: []string{"Check Splunk endpoint connectivity", "Verify Splunk token", "Check network connectivity"},
			// Avoid an alert feedback loop when alerts themselves are
			// delivered through Splunk.
			suppressAlert: config.AlertSplunkEnabled,
		})
	}
	if m.datadogExporter != nil {
		out = append(out, exporterTarget{
			name: "datadog", endpoint: config.DataDogEndpoint, export: m.datadogExporter.ExportTracesContext,
			recommendations: []string{"Check DataDog agent endpoint connectivity", "Verify DD-API-KEY if using direct ingest", "Check network connectivity"},
		})
	}
	if m.zipkinExporter != nil {
		out = append(out, exporterTarget{
			name: "zipkin", endpoint: config.ZipkinEndpoint, export: m.zipkinExporter.ExportTracesContext,
			recommendations: []string{"Check Zipkin endpoint connectivity", "Verify endpoint configuration", "Check network connectivity"},
		})
	}
	return out
}

// exportTraces hands each span to every exporter exactly once: the tracker
// snapshot advances a per-trace watermark, so a tick no longer re-sends every
// accumulated trace.
func (m *Manager) exportTraces(ctx context.Context, force bool) bool {
	if !m.acquireExport(ctx) {
		return false
	}
	defer m.releaseExport()
	var wg sync.WaitGroup
	for _, target := range m.exporterTargets() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.exportTo(ctx, target, force)
		}()
	}
	wg.Wait()
	return true
}

// acquireExport takes the single export slot, waiting for a running export
// no longer than ctx allows.
func (m *Manager) acquireExport(ctx context.Context) bool {
	m.exportSlotOnce.Do(func() { m.exportSlot = make(chan struct{}, 1) })
	select {
	case m.exportSlot <- struct{}{}:
		return true
	default:
	}
	select {
	case m.exportSlot <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (m *Manager) releaseExport() {
	<-m.exportSlot
}

func (m *Manager) exportTo(ctx context.Context, target exporterTarget, force bool) {
	traces := m.withoutDeclinedTraces(m.traceTracker.SnapshotForExport(m.exportInterval, force, target.name), target.name)
	if len(traces) == 0 {
		return
	}
	err := target.export(ctx, traces)
	rejected := exporter.RejectedSpans(err)
	var onlyRejected *exporter.RejectedSpansError
	if errors.As(err, &onlyRejected) {
		logger.Warn("Collector accepted the export but rejected some spans",
			zap.String("exporter", target.name), zap.Int64("rejected_spans", rejected),
			zap.String("error", alerting.RedactURLsInText(onlyRejected.Error())))
		err = nil
	}
	m.recordExport(target.name, err, rejected)
	if err != nil {
		m.reportExporterFailure(target, err)
	}
	// Advance only this exporter's watermark, and only past the spans it
	// must not be offered again.
	if done := settledTraces(traces, err); len(done) > 0 {
		m.traceTracker.CommitExport(done, target.name)
	}
}

// withoutDeclinedTraces drops the traces whose upstream service chose not to
// sample them, unless exportUnsampled is set, and marks them withheld from the
// exporter so they are offered again only if a sampled event joins the trace.
func (m *Manager) withoutDeclinedTraces(traces []*tracker.Trace, exporter string) []*tracker.Trace {
	if m.exportUnsampled {
		return traces
	}
	kept := traces[:0]
	var declined []*tracker.Trace
	for _, t := range traces {
		if t.UpstreamDeclined() {
			declined = append(declined, t)
			continue
		}
		kept = append(kept, t)
	}
	if len(declined) > 0 {
		m.traceTracker.CommitDeclined(declined, exporter)
	}
	return kept
}

// settledTraces returns the spans of a batch that must not be re-offered:
// all of them on success, none on a whole-batch failure, and on a partial
// failure every trace except those the exporter asks to retry, plus the
// leading spans of a retried trace the exporter already settled.
func settledTraces(traces []*tracker.Trace, err error) []*tracker.Trace {
	if err == nil {
		return traces
	}
	var partial *exporter.PartialExportError
	if !errors.As(err, &partial) {
		return nil
	}
	done := make([]*tracker.Trace, 0, len(traces))
	for _, t := range traces {
		if !partial.Retry(t.TraceID) {
			done = append(done, t)
			continue
		}
		if n := partial.SettledPrefix(t.TraceID); n > 0 {
			done = append(done, t.Prefix(n))
		}
	}
	return done
}

// reportExporterFailure logs and (unless suppressed) raises an alert for a
// failed export.
func (m *Manager) reportExporterFailure(target exporterTarget, err error) {
	safeErr := alerting.RedactURLsInText(err.Error())
	logger.Warn("Failed to export traces", zap.String("exporter", target.name), zap.String("error", safeErr))
	if target.suppressAlert {
		return
	}
	manager := alerting.GetGlobalManager()
	if manager == nil {
		return
	}
	manager.SendAlert(&alerting.Alert{
		Severity:  alerting.SeverityWarning,
		Title:     fmt.Sprintf("%s Exporter Failure", strings.ToUpper(target.name[:1])+target.name[1:]),
		Message:   fmt.Sprintf("Failed to export traces to %s: %s", target.name, safeErr),
		Timestamp: time.Now(),
		Source:    "exporter",
		Context: map[string]interface{}{
			"exporter": target.name,
			"endpoint": alerting.RedactURLForLog(target.endpoint),
			"error":    safeErr,
		},
		Recommendations: target.recommendations,
	})
}

// recordExport tallies one export batch for the exporter's status, and the
// spans the collector accepted the batch but rejected.
func (m *Manager) recordExport(name string, err error, rejected int64) {
	m.statsMu.Lock()
	defer m.statsMu.Unlock()
	if m.stats == nil {
		m.stats = map[string]*ExporterStatus{}
	}
	st, ok := m.stats[name]
	if !ok {
		st = &ExporterStatus{Exporter: name}
		m.stats[name] = st
	}
	st.RejectedSpans += rejected
	if err == nil {
		st.SucceededBatches++
		return
	}
	st.FailedBatches++
	st.LastError = alerting.RedactURLsInText(err.Error())
}

// Flush exports every pending span now, including spans of traces that are
// still settling, without stopping the manager.
func (m *Manager) Flush(ctx context.Context) {
	if !m.enabled {
		return
	}
	if !m.exportTraces(ctx, true) {
		m.recordUnflushed(ctx.Err())
	}
}

// recordUnflushed counts a failed batch for every exporter that still has
// spans to deliver when the flush gave up, so its status does not read as if
// everything had been sent.
func (m *Manager) recordUnflushed(cause error) {
	for _, target := range m.exporterTargets() {
		if m.hasPendingSpans(target.name) {
			m.recordExport(target.name, fmt.Errorf("final export not started: the previous one was still running: %w", cause), 0)
		}
	}
}

// hasPendingSpans reports whether the exporter has yet to be offered spans it
// may be sent.
func (m *Manager) hasPendingSpans(exporter string) bool {
	for _, t := range m.traceTracker.SnapshotForExport(m.exportInterval, true, exporter) {
		if m.exportUnsampled || !t.UpstreamDeclined() {
			return true
		}
	}
	return false
}

// ExportStatus returns the delivery record of every exporter that has
// attempted at least one batch, sorted by exporter name.
func (m *Manager) ExportStatus() []ExporterStatus {
	if !m.enabled {
		return nil
	}
	m.statsMu.Lock()
	defer m.statsMu.Unlock()
	out := make([]ExporterStatus, 0, len(m.stats))
	for _, st := range m.stats {
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Exporter < out[j].Exporter })
	return out
}

func (m *Manager) GetRequestFlowGraph() *graph.RequestFlowGraph {
	if !m.enabled {
		return nil
	}

	traces := m.traceTracker.SnapshotAll()
	return m.graphBuilder.BuildFromTraces(traces)
}

func (m *Manager) GetTraceCount() int {
	if !m.enabled {
		return 0
	}
	return m.traceTracker.GetTraceCount()
}

func (m *Manager) Shutdown(ctx context.Context) error {
	if !m.enabled {
		return nil
	}

	m.stopOnce.Do(func() { close(m.stopCh) })
	if m.cancelLoops != nil {
		m.cancelLoops()
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		m.wg.Wait()
		// Final flush: force-export spans of traces still settling.
		m.exportTraces(ctx, true)
		m.shutdownExporters(ctx)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		logger.Warn("Tracing shutdown exceeded its deadline; abandoning in-flight export", zap.Error(ctx.Err()))
	}
	return nil
}

// shutdownExporters closes every configured exporter, logging but not
// propagating individual failures.
func (m *Manager) shutdownExporters(ctx context.Context) {
	if m.otlpExporter != nil {
		if err := m.otlpExporter.Shutdown(ctx); err != nil {
			logger.Warn("Failed to shutdown OTLP exporter", zap.Error(err))
		}
	}
	if m.jaegerExporter != nil {
		if err := m.jaegerExporter.Shutdown(ctx); err != nil {
			logger.Warn("Failed to shutdown Jaeger exporter", zap.Error(err))
		}
	}
	if m.splunkExporter != nil {
		if err := m.splunkExporter.Shutdown(ctx); err != nil {
			logger.Warn("Failed to shutdown Splunk exporter", zap.Error(err))
		}
	}
	if m.datadogExporter != nil {
		if err := m.datadogExporter.Shutdown(ctx); err != nil {
			logger.Warn("Failed to shutdown DataDog exporter", zap.Error(err))
		}
	}
	if m.zipkinExporter != nil {
		if err := m.zipkinExporter.Shutdown(ctx); err != nil {
			logger.Warn("Failed to shutdown Zipkin exporter", zap.Error(err))
		}
	}
}

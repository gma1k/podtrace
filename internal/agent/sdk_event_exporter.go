package agent

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"

	"github.com/gma1k/podtrace/internal/alerting"
	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/logger"
	"github.com/gma1k/podtrace/internal/otlpresponse"
	"github.com/gma1k/podtrace/internal/safeconv"
	"github.com/gma1k/podtrace/internal/sanitize"
	"github.com/gma1k/podtrace/internal/spanattributes"
	"github.com/gma1k/podtrace/internal/tracing/extractor"
	bundlepkg "github.com/gma1k/podtrace/pkg/exporter/bundle"
	"github.com/gma1k/podtrace/pkg/tracer"
)

// sdkEventExporter is the shared event→span runtime used by every
// agent-side tracer.Exporter that emits OpenTelemetry SDK spans
// (OTLP, Jaeger via OTLP, Zipkin, DataDog, Splunk).
type sdkEventExporter struct {
	name       string
	cr         CRKey
	tp         *sdktrace.TracerProvider
	providers  *workloadProviders
	thresholds *PolicyThresholds
	metrics    *Metrics
	extractor  *extractor.HTTPExtractor
	observed   *deliveryObservingExporter
	queue      *spanQueueShare

	sampleAll bool

	shutdownBudget time.Duration

	// releaseMetrics drops this exporter's share of the OTLP metric
	// pusher. Nil on a zero-value exporter, so Close guards it.
	releaseMetrics func(context.Context) error
}

type sdkOption func(*sdkOptions)

type sdkOptions struct {
	metrics  *Metrics
	pushers  *metricPusherPool
	delivery *deliveryHealth
	queues   *spanQueueBudget
}

func withMetrics(m *Metrics) sdkOption {
	return func(o *sdkOptions) { o.metrics = m }
}

func withMetricPushers(p *metricPusherPool) sdkOption {
	return func(o *sdkOptions) { o.pushers = p }
}

func withDeliveryHealth(h *deliveryHealth) sdkOption {
	return func(o *sdkOptions) { o.delivery = h }
}

// withSpanQueueBudget bounds the spans the exporter holds by its share of the
// node-wide budget.
func withSpanQueueBudget(b *spanQueueBudget) sdkOption {
	return func(o *sdkOptions) { o.queues = b }
}

// newSDKEventExporter wires an SDK SpanExporter (the wire-format
// adapter, OTLP, Zipkin, etc.) into a TracerProvider shaped to the
// bundle's sampling, resource attribution, and batch settings, then
// returns a tracer.Exporter that emits one span per event.
var buildResource = resource.New

func newSDKEventExporter(name string, cr CRKey, b *BundlePayload, spanExporter sdktrace.SpanExporter, opts ...sdkOption) (tracer.Exporter, error) {
	var cfg sdkOptions
	for _, opt := range opts {
		opt(&cfg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sampler := sdktrace.AlwaysSample()
	sampleAll := true
	if b.Sample != nil && *b.Sample < 1 {
		sampleAll = false
		sampler = newKeyedRatioSampler(*b.Sample, b.SamplingKey)
	}
	if !b.ExportUnsampledSpans {
		sampler = followingUpstreamDecision(sampler)
	}

	res, err := buildResource(ctx,
		resource.WithAttributes(
			semconv.ServiceName("podtrace"),
			attribute.String("podtrace.cr.namespace", cr.Namespace),
			attribute.String("podtrace.cr.name", cr.Name),
			attribute.String("podtrace.exporter", name),
		),
	)
	if err != nil {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), exporterCloseTimeout)
		_ = spanExporter.Shutdown(shutdownCtx)
		shutdownCancel()
		return nil, fmt.Errorf("build resource: %w", err)
	}

	queue := cfg.queues.join(cr.Namespace)
	observed := &deliveryObservingExporter{
		inner:    spanExporter,
		cr:       cr,
		name:     name,
		metrics:  cfg.metrics,
		delivery: cfg.delivery,
		queue:    queue,
		now:      time.Now,
	}
	cfg.delivery.register(cr, observed)

	bsp := sdktrace.NewBatchSpanProcessor(observed,
		sdktrace.WithMaxQueueSize(maxSpanQueuePerExporter),
		sdktrace.WithMaxExportBatchSize(spanExportBatchSize),
		sdktrace.WithBatchTimeout(2*time.Second),
		sdktrace.WithExportTimeout(config.TracingExporterTimeout),
	)
	processor := &countingSpanProcessor{inner: bsp, cr: cr, metrics: cfg.metrics, queue: queue}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(processor),
		sdktrace.WithSampler(sampler),
		sdktrace.WithResource(res),
	)
	crAttrs := []attribute.KeyValue{
		attribute.String("podtrace.cr.namespace", cr.Namespace),
		attribute.String("podtrace.cr.name", cr.Name),
		attribute.String("podtrace.exporter", name),
	}

	exp := &sdkEventExporter{
		name:           fmt.Sprintf("%s/%s", name, cr.String()),
		cr:             cr,
		tp:             tp,
		providers:      newWorkloadProviders(tp, processor, sampler, crAttrs),
		metrics:        cfg.metrics,
		extractor:      extractor.NewHTTPExtractor(),
		observed:       observed,
		queue:          queue,
		sampleAll:      sampleAll,
		shutdownBudget: exporterShutdownBudget,
		releaseMetrics: noopRelease,
	}
	if b != nil && !b.Thresholds.IsZero() {
		exp.thresholds = policyThresholdsFromBundle(b.Thresholds)
	}
	if cfg.metrics != nil {
		cfg.metrics.ObserveEffectiveSampleRate(cr, b)
	}
	return exp, nil
}

// policyThresholdsFromBundle deep-copies the bundle's Thresholds into
// the agent-side struct.
func policyThresholdsFromBundle(in *bundleThresholds) *PolicyThresholds {
	if in == nil {
		return nil
	}
	out := &PolicyThresholds{}
	if in.ErrorRatePercent != nil {
		v := *in.ErrorRatePercent
		out.ErrorRatePercent = &v
	}
	if in.RTTSpikeMs != nil {
		v := *in.RTTSpikeMs
		out.RTTSpikeMs = &v
	}
	if in.FilesystemLatencyMs != nil {
		v := *in.FilesystemLatencyMs
		out.FilesystemLatencyMs = &v
	}
	return out
}

// bundleThresholds aliases the bundle package's Thresholds so the SDK
// exporter does not need to import that package directly (it already
// reaches it through BundlePayload).
type bundleThresholds = bundlepkg.Thresholds

func (e *sdkEventExporter) Name() string { return e.name }

// Export creates one span per event. This is a lossy compression of
// the semantic trace graph a full Tracker would assemble, but it
// faithfully captures "this event happened at this time with these
// attributes", enough for the agent's routing guarantees to be
// observable in any OTel-aware backend.
func (e *sdkEventExporter) Export(ctx context.Context, batch []*events.Event) error {
	if len(batch) == 0 {
		return nil
	}
	refused := 0
	defer func() { e.metrics.ObserveSpanBatched(e.cr, refused) }()
	for _, ev := range batch {
		if ev == nil {
			continue
		}
		if e.sampleAll && e.queue.full() {
			refused++
			e.appendThresholdAttributes(nil, ev)
			continue
		}
		tr := e.providers.tracerFor(ev.K8s)
		var startedAt time.Time
		if ev.Timestamp == 0 {
			startedAt = time.Now()
		} else {
			startedAt = ev.TimestampTime()
		}
		endedAt := startedAt.Add(time.Duration(safeUint64ToInt64(ev.LatencyNS)))

		spanCtx := ctx
		if parent, ok := e.remoteParent(ev); ok {
			spanCtx = trace.ContextWithSpanContext(ctx, parent)
		}
		_, span := tr.Start(spanCtx, sanitize.ValidUTF8(eventSpanName(ev)), trace.WithTimestamp(startedAt))
		attrs := []attribute.KeyValue{
			attribute.String("podtrace.event.type", eventTypeString(ev.Type)),
			attribute.Int64("podtrace.event.pid", int64(ev.PID)),
			attribute.Int64("podtrace.event.cgroup_id", safeUint64ToInt64(ev.CgroupID)),
			attribute.String("podtrace.event.process", ev.ProcessName),
			attribute.String("podtrace.event.target", ev.Target),
			attribute.Int64("podtrace.event.bytes", safeUint64ToInt64(ev.Bytes)),
			attribute.Int64("podtrace.event.latency_ns", safeUint64ToInt64(ev.LatencyNS)),
			attribute.Int("podtrace.event.error", int(ev.Error)),
		}
		if ev.Type == events.EventHTTPReq || ev.Type == events.EventHTTPResp {
			attrs = append(attrs,
				attribute.String("http.scheme", ev.HTTPScheme()),
				attribute.String("podtrace.http.transport", ev.HTTPProtoLabel()),
			)
		}
		if events.IsUnansweredConnect(ev) {
			attrs = append(attrs, attribute.Bool("podtrace.connect.unanswered", true))
		}
		if ev.Type == events.EventUSDT && ev.Details != "" {
			attrs = append(attrs, attribute.String("podtrace.usdt.probe", ev.Details))
		}
		if ev.Type == events.EventDNS && ev.Details != "" {
			attrs = append(attrs, attribute.String("dns.resolved", ev.Details))
		}
		attrs = append(attrs, spanattributes.Protocol(ev)...)
		if ev.PeerDstIP != "" {
			attrs = append(attrs,
				attribute.String("network.peer.address", ev.PeerDstIP),
				attribute.Int("network.peer.port", int(ev.PeerDstPort)),
			)
		}
		if ev.PeerSrcIP != "" {
			attrs = append(attrs,
				attribute.String("network.local.address", ev.PeerSrcIP),
				attribute.Int("network.local.port", int(ev.PeerSrcPort)),
			)
		}
		attrs = appendK8sAttributes(attrs, ev.K8s)
		attrs = e.appendThresholdAttributes(attrs, ev)
		span.SetAttributes(validUTF8Attributes(attrs)...)
		span.End(trace.WithTimestamp(endedAt))
	}
	return nil
}

// remoteParent derives the application span this event should hang under,
// from W3C/B3 trace context.
func (e *sdkEventExporter) remoteParent(ev *events.Event) (trace.SpanContext, bool) {
	traceIDHex, parentSpanHex := ev.TraceID, ev.ParentSpanID
	sampled := ev.TraceFlags&0x01 == 1
	if traceIDHex == "" && (ev.Type == events.EventHTTPReq || ev.Type == events.EventHTTPResp) && e.extractor != nil {
		tc := e.extractor.ExtractFromEvent(ev)
		if tc == nil {
			return trace.SpanContext{}, false
		}
		traceIDHex, parentSpanHex, sampled = tc.TraceID, tc.ParentSpanID, tc.IsSampled()
	}
	if traceIDHex == "" || parentSpanHex == "" {
		return trace.SpanContext{}, false
	}
	tid, err := trace.TraceIDFromHex(traceIDHex)
	if err != nil {
		return trace.SpanContext{}, false
	}
	sid, err := trace.SpanIDFromHex(parentSpanHex)
	if err != nil {
		return trace.SpanContext{}, false
	}
	var flags trace.TraceFlags
	if sampled {
		flags = trace.FlagsSampled
	}
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    tid,
		SpanID:     sid,
		TraceFlags: flags,
		Remote:     true,
	})
	return sc, sc.IsValid()
}

// appendThresholdAttributes evaluates the bundle's thresholds against
// one event and, for each one tripped, stamps a span attribute and
// bumps the corresponding Prometheus counter.
// Threshold semantics (per design):
//   - fs_slow:    LatencyNS > FilesystemLatencyMs       for EventOpen/Read/Write/Fsync/Unlink/Rename/Close
//   - rtt_spike:  LatencyNS > RTTSpikeMs     for EventTCPRecv/TCPSend/Connect
//   - error_rate: ev.IsError()              for any event (counts contribute to a future
//     rolling-window detector; the per-event tag is
//     stamped only when the threshold itself is set,
//     so users can grep their backend for "errors
//     sampled under an active error_rate policy")
func (e *sdkEventExporter) appendThresholdAttributes(attrs []attribute.KeyValue, ev *events.Event) []attribute.KeyValue {
	t := e.thresholds
	if t == nil {
		return attrs
	}
	if t.FilesystemLatencyMs != nil && isFilesystemEvent(ev.Type) {
		thresholdNs := safeconv.Int64ToUint64(int64(*t.FilesystemLatencyMs)) * uint64(config.NSPerMS)
		if ev.LatencyNS > thresholdNs {
			attrs = append(attrs,
				attribute.Bool("podtrace.threshold.fs_slow.tripped", true),
				attribute.Int64("podtrace.threshold.fs_slow.ms", int64(*t.FilesystemLatencyMs)),
			)
			e.recordTrip("fs_slow")
		}
	}
	if t.RTTSpikeMs != nil && isNetworkLatencyEvent(ev.Type) {
		thresholdNs := safeconv.Int64ToUint64(int64(*t.RTTSpikeMs)) * uint64(config.NSPerMS)
		if ev.LatencyNS > thresholdNs {
			attrs = append(attrs,
				attribute.Bool("podtrace.threshold.rtt_spike.tripped", true),
				attribute.Int64("podtrace.threshold.rtt_spike.ms", int64(*t.RTTSpikeMs)),
			)
			e.recordTrip("rtt_spike")
		}
	}
	if t.ErrorRatePercent != nil {
		isErr := ev.IsError()
		if isErr {
			attrs = append(attrs,
				attribute.Bool("podtrace.threshold.error_rate.observed", true),
				attribute.Int64("podtrace.threshold.error_rate.percent", int64(*t.ErrorRatePercent)),
			)
			e.recordTrip("error_rate")
		}
		if e.metrics != nil && events.IsL7Response(ev.Type) && !ev.IsClientL7Response() {
			if justBreached := e.metrics.ObserveErrorRate(e.cr, *t.ErrorRatePercent, isErr); justBreached {
				attrs = append(attrs,
					attribute.Bool("podtrace.threshold.error_rate.breached", true),
				)
				e.raiseTriggerAlert(ev, alerting.AlertSourceErrorRate, alerting.SeverityCritical, "error-rate threshold breached")
			}
		}
	}
	return attrs
}

// raiseTriggerAlert publishes an alert (via the global alert manager) that
// the Kubernetes-Event sink turns into a flight-recorder trigger Event.
func (e *sdkEventExporter) raiseTriggerAlert(ev *events.Event, source string, severity alerting.AlertSeverity, title string) {
	if ev.K8s == nil || ev.K8s.PodName == "" || ev.K8s.Namespace == "" {
		return
	}
	mgr := alerting.GetGlobalManager()
	if mgr == nil {
		return
	}
	mgr.SendAlert(&alerting.Alert{
		Severity:  severity,
		Title:     title,
		Message:   title,
		Timestamp: time.Now(),
		Source:    source,
		PodName:   ev.K8s.PodName,
		Namespace: ev.K8s.Namespace,
	})
}

func (e *sdkEventExporter) recordTrip(kind string) {
	if e.metrics == nil {
		return
	}
	e.metrics.RecordThresholdTripped(e.cr, kind)
}

// isFilesystemEvent reports whether the event type is one the FS-slow
// threshold should be evaluated against.
func isFilesystemEvent(t events.EventType) bool {
	switch t {
	case events.EventOpen, events.EventClose, events.EventRead,
		events.EventWrite, events.EventFsync, events.EventUnlink, events.EventRename:
		return true
	default:
		return false
	}
}

// isNetworkLatencyEvent reports whether the event type carries a
// meaningful latency the RTT-spike threshold should be evaluated against.
func isNetworkLatencyEvent(t events.EventType) bool {
	switch t {
	case events.EventConnect, events.EventTCPSend, events.EventTCPRecv,
		events.EventUDPSend, events.EventUDPRecv:
		return true
	default:
		return false
	}
}

func (e *sdkEventExporter) Close(ctx context.Context) error {
	// Release the metric pusher whatever happens to the span side: the
	// two signals share an endpoint but not a lifetime, and leaking a
	// pusher would keep pushing for a CR that no longer exists.
	var metricErr error
	if e.releaseMetrics != nil {
		metricErr = e.releaseMetrics(ctx)
	}
	if e.tp == nil {
		return metricErr
	}
	defer e.queue.leave()
	budget := e.shutdownBudget
	if budget <= 0 {
		budget = exporterShutdownBudget
	}
	shutdownCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	err := e.tp.Shutdown(shutdownCtx)
	if err != nil && shutdownCtx.Err() != nil && e.observed != nil {
		e.observed.abort()
	}
	return errors.Join(err, metricErr)
}

// validUTF8Attributes replaces invalid UTF-8 in string attribute values.
// The values come from raw BPF buffers (a request path cut mid-rune at the
// capture limit, a non-UTF-8 file name), and a single invalid string makes
// the OTLP request for the whole batch fail to marshal.
func validUTF8Attributes(attrs []attribute.KeyValue) []attribute.KeyValue {
	for i, kv := range attrs {
		if kv.Value.Type() != attribute.STRING {
			continue
		}
		if v := kv.Value.AsString(); !utf8.ValidString(v) {
			attrs[i] = attribute.String(string(kv.Key), sanitize.ValidUTF8(v))
		}
	}
	return attrs
}

var _ tracer.Exporter = (*sdkEventExporter)(nil)

// deliveryObservingExporter wraps an SDK SpanExporter to make export
// (delivery) failures observable.
type deliveryObservingExporter struct {
	inner    sdktrace.SpanExporter
	cr       CRKey
	name     string
	metrics  *Metrics
	delivery *deliveryHealth
	queue    *spanQueueShare
	now      func() time.Time

	mu        sync.Mutex
	failing   bool
	rejecting bool

	aborted                atomic.Bool
	unreadableAnswerLogged atomic.Bool
}

// errExporterAborted is returned for every batch the processor still drains
// after the exporter ran out of shutdown time.
var errExporterAborted = errors.New("exporter closed before its queue drained")

// abort stops the wrapped exporter, cancelling in-flight requests, and makes
// every later batch fail at once without touching the network or marking
// the CR's delivery as failing: the CR is going away.
func (e *deliveryObservingExporter) abort() {
	if !e.aborted.CompareAndSwap(false, true) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), exporterCloseTimeout)
	defer cancel()
	_ = e.inner.Shutdown(ctx)
}

func (e *deliveryObservingExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	defer e.queue.release(len(spans))
	if e.aborted.Load() {
		e.metrics.ObserveExportDelivery(e.cr, len(spans), errExporterAborted)
		return errExporterAborted
	}
	response := &otlpresponse.Recorder{}
	err := e.inner.ExportSpans(otlpresponse.WithRecorder(ctx, response), spans)
	if err != nil && e.aborted.Load() {
		e.metrics.ObserveExportDelivery(e.cr, len(spans), err)
		return err
	}
	rejectedAny := false
	if rejected, ok := otlpresponse.RejectedSpans(err); ok {
		rejectedAny = e.observePartialSuccess(len(spans), rejected, err)
		err = nil
	} else {
		if err != nil && response.Accepted() {
			e.noteUnreadableAnswer(response.Status(), err)
			err = nil
		}
		e.metrics.ObserveExportDelivery(e.cr, len(spans), err)
	}
	if err != nil {
		e.delivery.fail(e.cr, e, e.name, err, e.clock())
		e.mu.Lock()
		firstFailure := !e.failing
		e.failing = true
		e.mu.Unlock()
		if firstFailure {
			logger.Warn("exporter delivery failing: spans are being captured but NOT reaching the backend; "+
				"check the ExporterConfig endpoint/credentials and that the collector is reachable",
				zap.String("cr", e.cr.String()),
				zap.String("exporter", e.name),
				zap.Int("spans_dropped", len(spans)),
				zap.String("error", deliveryErrorText(err)))
			logger.Debug("exporter delivery failure detail",
				zap.String("cr", e.cr.String()),
				zap.String("exporter", e.name),
				zap.Error(err))
		}
		return err
	}
	e.delivery.delivered(e.cr, e)
	e.mu.Lock()
	recovered := e.failing
	e.failing = false
	if !rejectedAny {
		e.rejecting = false
	}
	e.mu.Unlock()
	if recovered {
		logger.Info("exporter delivery recovered",
			zap.String("cr", e.cr.String()), zap.String("exporter", e.name))
	}
	return nil
}

// noteUnreadableAnswer logs, once per exporter, that the collector took a
// batch (a 2xx) with an answer the OTLP client could not read, such as a
// gateway's plain "OK".
func (e *deliveryObservingExporter) noteUnreadableAnswer(status int, err error) {
	if !e.unreadableAnswerLogged.CompareAndSwap(false, true) {
		return
	}
	logger.Warn("collector accepted the batch but its answer could not be read; counting the spans as delivered",
		zap.String("cr", e.cr.String()),
		zap.String("exporter", e.name),
		zap.Int("status", status),
		zap.String("error", deliveryErrorText(err)))
}

// observePartialSuccess counts a batch the collector accepted while
// rejecting some of its spans: the rest were delivered, and resending the
// rejected ones would only get them rejected again.
func (e *deliveryObservingExporter) observePartialSuccess(spans int, rejected int64, err error) bool {
	dropped := int(min(rejected, int64(spans)))
	e.metrics.ObserveExportDelivery(e.cr, spans-dropped, nil)
	e.metrics.ObserveExportDelivery(e.cr, dropped, err)
	if dropped == 0 {
		return false
	}
	e.mu.Lock()
	firstRejection := !e.rejecting
	e.rejecting = true
	e.mu.Unlock()
	if firstRejection {
		logger.Warn("collector accepted the export but rejected some spans",
			zap.String("cr", e.cr.String()),
			zap.String("exporter", e.name),
			zap.Int("spans_rejected", dropped),
			zap.String("error", deliveryErrorText(err)))
	}
	return true
}

func (e *deliveryObservingExporter) clock() time.Time {
	if e.now == nil {
		return time.Now()
	}
	return e.now()
}

func (e *deliveryObservingExporter) Shutdown(ctx context.Context) error {
	e.delivery.unregister(e.cr, e)
	return e.inner.Shutdown(ctx)
}

// countingSpanProcessor counts spans accepted into the wrapped processor's
// queue (one per OnEnd, i.e. post-sampling) before the BatchSpanProcessor
// makes its enqueue-or-drop decision, so queue-overflow drops are derivable.
type countingSpanProcessor struct {
	inner   sdktrace.SpanProcessor
	cr      CRKey
	metrics *Metrics
	queue   *spanQueueShare

	flushing atomic.Bool
}

func (p *countingSpanProcessor) OnStart(parent context.Context, s sdktrace.ReadWriteSpan) {
	p.inner.OnStart(parent, s)
}

// OnEnd hands a sampled span on only while the exporter's share of the
// node-wide queue budget has room, and starts sending early when the share
// is too small for the processor ever to fill a batch on its own.
func (p *countingSpanProcessor) OnEnd(s sdktrace.ReadOnlySpan) {
	p.metrics.ObserveSpanBatched(p.cr, 1)
	if s.SpanContext().IsSampled() && !p.queue.acquire() {
		return
	}
	p.inner.OnEnd(s)
	if p.queue.wantsFlush() && p.flushing.CompareAndSwap(false, true) {
		go p.flushWhileWanted()
	}
}

// flushWhileWanted sends the processor's batch until the share is empty, or
// a send gave back no room (a stalled collector, or a processor already shut
// down).
func (p *countingSpanProcessor) flushWhileWanted() {
	defer p.flushing.Store(false)
	for {
		before := p.queue.released.Load()
		ctx, cancel := context.WithTimeout(context.Background(), config.TracingExporterTimeout)
		_ = p.inner.ForceFlush(ctx)
		cancel()
		if p.queue.held.Load() == 0 || p.queue.released.Load() == before {
			return
		}
	}
}

func (p *countingSpanProcessor) Shutdown(ctx context.Context) error { return p.inner.Shutdown(ctx) }
func (p *countingSpanProcessor) ForceFlush(ctx context.Context) error {
	return p.inner.ForceFlush(ctx)
}

var _ sdktrace.SpanProcessor = (*countingSpanProcessor)(nil)

var _ sdktrace.SpanExporter = (*deliveryObservingExporter)(nil)

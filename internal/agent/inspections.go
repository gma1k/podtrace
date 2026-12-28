package agent

import (
	"context"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/gma1k/podtrace/internal/alerting"
	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/diagnose/detector"
	"github.com/gma1k/podtrace/internal/inspect"
	"github.com/gma1k/podtrace/internal/sanitize"
)

// Closing the loop from the continuous plane to the diagnostic one.
type alertSink interface {
	Send(ctx context.Context, alert *alerting.Alert) error
}

// issueAlerter raises an alert for each activated issue.
type issueAlerter struct {
	events     alertSink
	manager    *alerting.Manager
	resolvePod func(namespace, workload string) string
	now        func() time.Time
	logger     logr.Logger

	unresolvedPods prometheus.Counter
	undelivered    prometheus.Counter

	eventBudget   *alerting.NamespaceRateLimiter
	eventsLimited prometheus.Counter
}

func newIssueAlerter(metrics *Metrics, manager *alerting.Manager, events alertSink, resolvePod func(string, string) string, logger logr.Logger) *issueAlerter {
	return &issueAlerter{
		events:         events,
		manager:        manager,
		resolvePod:     resolvePod,
		now:            time.Now,
		logger:         logger,
		unresolvedPods: metrics.IssuePodUnresolved,
		undelivered:    metrics.IssueAlertUndelivered,
		eventBudget:    alerting.NewIssueEventRateLimiter(config.AlertRateLimitPerMinute),
		eventsLimited:  metrics.AlertsRateLimited.WithLabelValues(alerting.DropReasonEventIssueRateLimit),
	}
}

func (a *issueAlerter) IssueActivated(issue detector.Issue) {
	pod := issue.Subject.Pod
	if pod == "" && a.resolvePod != nil {
		pod = a.resolvePod(issue.Subject.Namespace, issue.Subject.Workload)
	}
	if pod == "" {
		a.logger.Info("issue activated but no pod could be resolved; it will not start a session",
			"issue", issue.ID, "namespace", issue.Subject.Namespace,
			"workload", issue.Subject.Workload)
		if a.unresolvedPods != nil {
			a.unresolvedPods.Inc()
		}
		return
	}

	a.logger.Info("issue activated",
		"issue", issue.ID, "severity", issue.Severity,
		"namespace", issue.Subject.Namespace, "workload", issue.Subject.Workload,
		"pod", pod, "resource", issue.Subject.Resource)

	a.deliver(&alerting.Alert{
		Severity:        issue.Severity,
		Source:          alerting.AlertSourceIssue,
		Namespace:       issue.Subject.Namespace,
		PodName:         pod,
		Title:           sanitize.Terminal(issue.Message),
		Message:         sanitize.Terminal(withLikelyCauses(issue)),
		Timestamp:       a.now(),
		ErrorCode:       string(issue.ID),
		Recommendations: []string{sanitize.Terminal(issue.Remediation)},
		Context:         issueContext(issue),
	})
}

// deliver routes one issue alert so that exactly one Kubernetes Event results.
func (a *issueAlerter) deliver(alert *alerting.Alert) {
	managerLive := a.manager != nil && a.manager.IsEnabled()

	if managerLive && config.AlertEventsEnabled {
		a.manager.SendAlert(alert)
		return
	}

	// Otherwise the manager cannot produce the Event the trigger contract
	// needs, so write it ourselves.
	if a.events != nil && a.eventBudget != nil && !a.eventBudget.Allow(alert.Namespace) {
		a.eventsLimited.Inc()
	} else if a.events != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := a.events.Send(ctx, alert); err != nil {
			a.logger.Error(err, "could not write the issue trigger Event; this issue "+
				"cannot start a session",
				"issue", alert.ErrorCode, "namespace", alert.Namespace, "pod", alert.PodName)
			if a.undelivered != nil {
				a.undelivered.Inc()
			}
		}
	} else if a.undelivered != nil {
		a.undelivered.Inc()
	}

	if managerLive {
		a.manager.SendAlert(alert)
	}
}

func (a *issueAlerter) IssueCleared(issue detector.Issue) {
	a.logger.Info("issue cleared",
		"issue", issue.ID, "namespace", issue.Subject.Namespace,
		"workload", issue.Subject.Workload, "resource", issue.Subject.Resource)
}

func (a *issueAlerter) IssueEvicted(issue detector.Issue) {
	a.logger.Info("issue still firing but no longer tracked: its namespace is over its share of the inspection budget",
		"issue", issue.ID, "namespace", issue.Subject.Namespace,
		"workload", issue.Subject.Workload, "resource", issue.Subject.Resource)
}

// withLikelyCauses appends what likely caused the issue to its message.
func withLikelyCauses(issue detector.Issue) string {
	if len(issue.Causes) == 0 {
		return issue.Message
	}
	return issue.Message + ". Likely cause: " + strings.Join(causeNames(issue.Causes), "; ")
}

func causeNames(causes []detector.Cause) []string {
	out := make([]string, 0, len(causes))
	for _, c := range causes {
		out = append(out, c.String())
	}
	return out
}

// issueContext carries the evidence onto the alert so a consumer can see the
// measured values without re-running the query.
func issueContext(issue detector.Issue) map[string]interface{} {
	out := map[string]interface{}{
		"issue_id":  string(issue.ID),
		"namespace": issue.Subject.Namespace,
		"workload":  issue.Subject.Workload,
	}
	if issue.Subject.Container != "" {
		out["container"] = issue.Subject.Container
	}
	if issue.Subject.Resource != "" {
		out["resource"] = issue.Subject.Resource
	}
	if len(issue.Causes) > 0 {
		out["likely_causes"] = causeNames(issue.Causes)
	}
	for _, ev := range issue.Evidence {
		out[ev.Name] = ev.Value
		if ev.Threshold != 0 {
			out[ev.Name+"_threshold"] = ev.Threshold
		}
	}
	return out
}

// enricherPodResolver adapts the enricher to the resolver the alerter needs.
func enricherPodResolver(e *PodEnricher) func(string, string) string {
	if e == nil {
		return nil
	}
	return func(namespace, workload string) string {
		pod, _ := e.PodFor(namespace, workload)
		return pod
	}
}

// inspectionThresholds reads the configured thresholds.
func inspectionThresholds() inspect.Thresholds {
	return inspect.Thresholds{
		ErrorRatePercent:     config.InspectionErrorRatePercent,
		MinRequestsPerSecond: config.InspectionMinRequestsPerSecond,
		MeanLatency:          config.InspectionMeanLatency,
		AcquireMean:          config.InspectionAcquireMean,
		UtilizationWarn:      config.AlertWarnPct,
		UtilizationCritical:  config.AlertCritPct,
		UtilizationEmergency: config.AlertEmergPct,

		RTTSpikeBound:    time.Duration(config.RTTSpikeThresholdMS) * time.Millisecond,
		SpikeRatePercent: config.SpikeRateThreshold,

		PoolUtilizationWarn:     config.InspectionPoolUtilizationPct,
		PoolUtilizationCritical: config.InspectionPoolUtilizationPct + 10,

		CPUBlockedMean: config.InspectionCPUBlockedMean,
		MinPreemptions: uint64(max(config.InspectionMinPreemptions, 0)),

		DNSSlowBound:       inspect.DefaultThresholds().DNSSlowBound,
		DNSSlowRatePercent: config.InspectionDNSSlowLookupPct,

		FSSlowBound:       inspect.DefaultThresholds().FSSlowBound,
		FSSlowRatePercent: config.InspectionFSSlowOperationsPct,

		DNSFailureRatePercent: config.InspectionDNSFailurePct,

		TLSHandshakeFailurePercent: config.InspectionTLSFailurePct,

		LockWaitMean: config.InspectionLockWaitMean,

		HoldTime: config.InspectionsHoldTime,
	}
}

// buildInspectionEngine constructs the engine, or nil when inspections are
// off.
func buildInspectionEngine(metrics *Metrics, sink inspect.FamilySource, resolvePod func(string, string) string, events alertSink, logger logr.Logger) (*inspect.Engine, error) {
	if !config.InspectionsEnabled {
		return nil, nil
	}

	var alerter *issueAlerter
	if config.InspectionsAlerts {
		alerter = newIssueAlerter(metrics, alerting.GetGlobalManager(), events, resolvePod, logger)
		if events == nil {
			logger.Info("inspection alerts are on but no Event writer is available; " +
				"issues will be graphed and will not start sessions")
		}
	}

	var observer inspect.Observer
	if alerter != nil {
		observer = alerter
	}

	return inspect.New(inspect.Options{
		Source:     sink,
		Registerer: metrics.Registerer(),
		Thresholds: inspectionThresholds(),
		Observer:   observer,
		ResolvePod: resolvePod,
		Budget:     config.InspectionsBudget,
	})
}

// startInspectionEngine builds the engine, or says why there is none: an
// agent whose inspections cannot start still traces and serves its metrics.
func startInspectionEngine(metrics *Metrics, sink inspect.FamilySource, resolvePod func(string, string) string, events alertSink, logger logr.Logger) *inspect.Engine {
	engine, err := buildInspectionEngine(metrics, sink, resolvePod, events, logger)
	if err != nil {
		logger.Error(err, "continuous inspections unavailable")
		return nil
	}
	return engine
}

// runInspections evaluates the rules on an interval.
func runInspections(ctx context.Context, engine *inspect.Engine, logger logr.Logger) error {
	if engine == nil {
		return nil
	}
	logger.Info("continuous inspections enabled",
		"interval", config.InspectionsInterval,
		"alerts", config.InspectionsAlerts,
		"budget", config.InspectionsBudget)

	ticker := time.NewTicker(config.InspectionsInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			activated, err := engine.Evaluate()
			if err != nil {
				logger.Error(err, "inspection pass could not gather metrics fully")
			}
			for _, issue := range activated {
				logger.V(1).Info("inspection issue", "issue", issue.ID, "message", issue.Message)
			}
		}
	}
}

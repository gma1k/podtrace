package alerting

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/gma1k/podtrace/internal/config"
)

// alertLog is a package-level zap logger for the alerting package.
// It cannot use internal/logger because logger imports alerting (cycle).
var alertLog *zap.Logger

func init() {
	if l, err := zap.NewProduction(); err == nil {
		alertLog = l
	} else {
		alertLog = zap.NewNop()
	}
}

// Manager routes every alert down two independent lanes. The external lane
// (webhook, Slack, Splunk) applies the severity floor, deduplication, the
// per-namespace budget and the node ceiling.
type Manager struct {
	senders           []Sender
	deduplicator      *AlertDeduplicator
	rateLimiter       *NamespaceRateLimiter
	nodeRateLimiter   *RateLimiter
	eventDeduplicator *AlertDeduplicator
	eventRateLimiter  *NamespaceRateLimiter
	issueRateLimiter  *NamespaceRateLimiter
	dropObserver      func(reason string)
	enabled           bool
	mu                sync.RWMutex
	cleanupTicker     *time.Ticker
	stopCh            chan struct{}
	stopOnce          sync.Once
	shuttingDown      bool
	wg                sync.WaitGroup
}

// deliveryBudget is the per-alert deadline handed to each sender.
func deliveryBudget() time.Duration {
	budget := time.Duration(config.AlertMaxRetries+1) * config.AlertHTTPTimeout
	for attempt := 1; attempt <= config.AlertMaxRetries; attempt++ {
		budget += cappedBackoff(config.DefaultAlertRetryBackoffBase, attempt)
	}
	return budget + 5*time.Second
}

// redactURLForLog returns a URL safe to log (userinfo, query and fragment
// stripped, only scheme://host retained).
func redactURLForLog(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[invalid-url]"
	}
	return u.Scheme + "://" + u.Host
}

func RedactURLForLog(raw string) string {
	return redactURLForLog(raw)
}

var embeddedURLPattern = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>` + "`" + `]+`)

// RedactURLsInText returns s with every URL in it cut down to scheme://host.
func RedactURLsInText(s string) string {
	return RewriteURLsInText(s, redactURLForLog)
}

// RewriteURLsInText returns s with every URL in it replaced by rewrite's
// result.
func RewriteURLsInText(s string, rewrite func(string) string) string {
	return embeddedURLPattern.ReplaceAllStringFunc(s, func(match string) string {
		trimmed := strings.TrimRight(match, `.,:;!?)]}"'`)
		return rewrite(trimmed) + match[len(trimmed):]
	})
}

// redactedError presents err with every embedded URL cut down to
// scheme://host.
type redactedError struct{ err error }

func (e redactedError) Error() string { return RedactURLsInText(e.err.Error()) }

func (e redactedError) Unwrap() error { return e.err }

// redactSendError returns err with the request URL redacted. A *url.Error is
// rebuilt rather than wrapped so errors.As callers find only the redacted
// URL, while errors.Is still reaches context.DeadlineExceeded and friends.
func redactSendError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return &url.Error{Op: ue.Op, URL: redactURLForLog(ue.URL), Err: redactedError{ue.Err}}
	}
	return redactedError{err}
}

func NewManager() (*Manager, error) {
	if !config.AlertingEnabled {
		return &Manager{enabled: false}, nil
	}
	manager := &Manager{
		senders:         make([]Sender, 0),
		deduplicator:    NewAlertDeduplicator(config.AlertDeduplicationWindow),
		rateLimiter:     NewNamespaceRateLimiter(config.AlertRateLimitPerMinute),
		nodeRateLimiter: NewRateLimiter(config.AlertNodeRateLimitPerMinute),
		enabled:         true,
		stopCh:          make(chan struct{}),
	}
	if config.AlertWebhookURL != "" {
		webhookSender, err := NewWebhookSender(config.AlertWebhookURL, config.AlertHTTPTimeout)
		if err != nil {
			alertLog.Warn("Failed to create webhook alert sender — alerts will not be delivered via webhook",
				zap.Error(err), zap.String("url", redactURLForLog(config.AlertWebhookURL)))
		} else {
			retrySender := NewRetrySender(webhookSender, config.AlertMaxRetries, config.DefaultAlertRetryBackoffBase)
			manager.senders = append(manager.senders, retrySender)
		}
	}
	if config.AlertSlackWebhookURL != "" {
		slackSender, err := NewSlackSender(config.AlertSlackWebhookURL, config.AlertSlackChannel, config.AlertHTTPTimeout)
		if err != nil {
			alertLog.Warn("Failed to create Slack alert sender — alerts will not be delivered via Slack",
				zap.Error(err), zap.String("url", redactURLForLog(config.AlertSlackWebhookURL)))
		} else {
			retrySender := NewRetrySender(slackSender, config.AlertMaxRetries, config.DefaultAlertRetryBackoffBase)
			manager.senders = append(manager.senders, retrySender)
		}
	}
	if config.AlertSplunkEnabled {
		splunkEndpoint := config.GetSplunkEndpoint()
		splunkToken := config.GetSplunkToken()
		if splunkEndpoint != "" && splunkToken != "" {
			splunkSender, err := NewSplunkAlertSender(splunkEndpoint, splunkToken, config.AlertHTTPTimeout)
			if err != nil {
				alertLog.Warn("Failed to create Splunk alert sender — alerts will not be delivered via Splunk",
					zap.Error(err), zap.String("endpoint", redactURLForLog(splunkEndpoint)))
			} else {
				retrySender := NewRetrySender(splunkSender, config.AlertMaxRetries, config.DefaultAlertRetryBackoffBase)
				manager.senders = append(manager.senders, retrySender)
			}
		}
	}
	if len(manager.senders) == 0 {
		return &Manager{enabled: false}, nil
	}
	manager.cleanupTicker = time.NewTicker(1 * time.Hour)
	manager.wg.Add(1)
	go manager.cleanupLoop()
	return manager, nil
}

// Reasons an alert was dropped by rate limiting, as passed to the observer
// set with SetDropObserver.
const (
	DropReasonNamespaceRateLimit      = "namespace_rate_limit"
	DropReasonNodeRateLimit           = "node_rate_limit"
	DropReasonEventNamespaceRateLimit = "event_namespace_rate_limit"
	DropReasonIssueNodeShare          = "issue_node_share"
	DropReasonEventIssueRateLimit     = "event_issue_rate_limit"
)

// NamespaceScopedSender is implemented by a sender whose output stays inside
// the alert's own namespace, such as the Kubernetes Event sink the flight
// recorder triggers on.
type NamespaceScopedSender interface {
	NamespaceScoped() bool
}

func namespaceScoped(s Sender) bool {
	scoped, ok := s.(NamespaceScopedSender)
	return ok && scoped.NamespaceScoped()
}

// SetDropObserver registers fn to be called, with a DropReason* value, for
// every alert a rate limit drops, so the loss is countable.
func (m *Manager) SetDropObserver(fn func(reason string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dropObserver = fn
}

func (m *Manager) SendAlert(alert *Alert) {
	if alert == nil {
		return
	}
	m.mu.RLock()
	if !m.enabled {
		m.mu.RUnlock()
		return
	}
	var scoped, external []Sender
	for _, sender := range m.senders {
		if namespaceScoped(sender) {
			scoped = append(scoped, sender)
		} else {
			external = append(external, sender)
		}
	}
	deduplicator, rateLimiter, nodeRateLimiter := m.deduplicator, m.rateLimiter, m.nodeRateLimiter
	eventDeduplicator, eventRateLimiter, issueRateLimiter := m.eventDeduplicator, m.eventRateLimiter, m.issueRateLimiter
	dropObserver := m.dropObserver
	m.mu.RUnlock()

	if len(scoped) > 0 && !admitToTriggerLane(alert, eventDeduplicator, eventRateLimiter, issueRateLimiter, dropObserver) {
		scoped = nil
	}
	if len(external) > 0 && !admitToExternalLane(alert, deduplicator, rateLimiter, nodeRateLimiter, dropObserver) {
		external = nil
	}
	if len(scoped) == 0 && len(external) == 0 {
		return
	}

	m.mu.RLock()
	if m.shuttingDown {
		m.mu.RUnlock()
		return
	}
	// wg.Add must happen before RUnlock so Shutdown cannot observe a zero
	// counter between the shutting-down check and the goroutine spawn.
	m.wg.Add(laneGoroutines(scoped) + laneGoroutines(external))
	m.mu.RUnlock()

	m.deliver(alert, scoped, eventDeduplicator)
	m.deliver(alert, external, deduplicator)
}

// raisedOnce reports whether the alert is an issue activation.
func raisedOnce(alert *Alert) bool {
	return alert.Source == AlertSourceIssue
}

// admitToTriggerLane decides whether the namespace-scoped senders get the
// alert.
func admitToTriggerLane(alert *Alert, deduplicator *AlertDeduplicator, rateLimiter, issueRateLimiter *NamespaceRateLimiter, dropObserver func(string)) bool {
	if alert.PodName == "" || alert.Namespace == "" {
		return false
	}
	if !deduplicator.ShouldSend(alert) {
		return false
	}
	reason := DropReasonEventNamespaceRateLimit
	if raisedOnce(alert) {
		rateLimiter, reason = issueRateLimiter, DropReasonEventIssueRateLimit
	}
	if !rateLimiter.Allow(alert.Namespace) {
		deduplicator.Forget(alert)
		observeDrop(dropObserver, reason)
		return false
	}
	return true
}

// admitToExternalLane decides whether the webhook, Slack and Splunk senders
// get the alert: the configured severity floor, then deduplication, then the
// namespace budget (which an issue activation skips), then the node ceiling.
func admitToExternalLane(alert *Alert, deduplicator *AlertDeduplicator, rateLimiter *NamespaceRateLimiter, nodeRateLimiter *RateLimiter, dropObserver func(string)) bool {
	if !ShouldSendAlert(alert.Severity) {
		return false
	}
	if !deduplicator.ShouldSend(alert) {
		return false
	}
	spentNamespace := false
	if !raisedOnce(alert) {
		if !rateLimiter.Allow(alert.Namespace) {
			deduplicator.Forget(alert)
			observeDrop(dropObserver, DropReasonNamespaceRateLimit)
			return false
		}
		spentNamespace = true
	}
	if nodeRateLimiter == nil {
		return true
	}
	if reason := spendNodeCeiling(nodeRateLimiter, alert); reason != "" {
		if spentNamespace {
			rateLimiter.Refund(alert.Namespace)
		}
		deduplicator.Forget(alert)
		observeDrop(dropObserver, reason)
		return false
	}
	return true
}

// oneShotNodeReserveDivisor sets the share of the node ceiling kept for issue
// activations: a tenth of it, none below a ceiling of 10.
const oneShotNodeReserveDivisor = 10

// spendNodeCeiling spends one admission of the node ceiling, or returns why it
// could not.
func spendNodeCeiling(limiter *RateLimiter, alert *Alert) string {
	if !raisedOnce(alert) {
		if limiter.AllowKeeping(limiter.limit / oneShotNodeReserveDivisor) {
			return ""
		}
		return DropReasonNodeRateLimit
	}
	switch limiter.AllowSharing(alert.Namespace) {
	case shareAdmitted:
		return ""
	case shareExceeded:
		return DropReasonIssueNodeShare
	default:
		return DropReasonNodeRateLimit
	}
}

// laneGoroutines is how many wg slots deliver uses for a lane: one per sender
// plus the goroutine that waits for them.
func laneGoroutines(senders []Sender) int {
	if len(senders) == 0 {
		return 0
	}
	return len(senders) + 1
}

// deliver fans the alert out to one lane's senders, one goroutine each with
// its OWN copy of the alert: senders mutate it (Sanitize truncates fields),
// and a shared pointer raced sibling goroutines marshaling it concurrently.
func (m *Manager) deliver(alert *Alert, senders []Sender, deduplicator *AlertDeduplicator) {
	if len(senders) == 0 {
		return
	}
	var successes atomic.Int64
	var deliveries sync.WaitGroup
	for _, sender := range senders {
		deliveries.Add(1)
		go func(s Sender, a *Alert) {
			defer m.wg.Done()
			defer deliveries.Done()
			ctx, cancel := context.WithTimeout(context.Background(), deliveryBudget())
			defer cancel()
			if err := s.Send(ctx, a); err != nil {
				alertLog.Warn("Alert delivery failed",
					zap.String("sender", s.Name()),
					zap.String("alert", a.Title),
					zap.String("error", RedactURLsInText(err.Error())))
			} else {
				successes.Add(1)
			}
		}(sender, alert.Clone())
	}
	go func() {
		defer m.wg.Done()
		deliveries.Wait()
		if successes.Load() == 0 {
			deduplicator.Forget(alert)
		}
	}()
}

func observeDrop(observer func(reason string), reason string) {
	if observer != nil {
		observer(reason)
	}
}

func (m *Manager) cleanupLoop() {
	defer m.wg.Done()
	for {
		select {
		case <-m.stopCh:
			return
		case <-m.cleanupTicker.C:
			m.mu.RLock()
			deduplicators := []*AlertDeduplicator{m.deduplicator, m.eventDeduplicator}
			rateLimiters := []*NamespaceRateLimiter{m.rateLimiter, m.eventRateLimiter, m.issueRateLimiter}
			m.mu.RUnlock()
			for _, deduplicator := range deduplicators {
				if deduplicator != nil {
					deduplicator.Cleanup(config.AlertDeduplicationWindow * 2)
				}
			}
			for _, rateLimiter := range rateLimiters {
				if rateLimiter != nil {
					rateLimiter.Cleanup()
				}
			}
		}
	}
}

// Shutdown waits for in-flight alert deliveries (bounded by ctx) and is
// idempotent — a second call no longer panics on the closed stop channel.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	if !m.enabled {
		m.mu.Unlock()
		return nil
	}
	m.shuttingDown = true
	stopCh, cleanupTicker := m.stopCh, m.cleanupTicker
	m.mu.Unlock()
	m.stopOnce.Do(func() {
		close(stopCh)
	})
	if cleanupTicker != nil {
		cleanupTicker.Stop()
	}
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) AddSender(sender Sender) {
	if sender == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addSenderLocked(sender)
}

// addSenderLocked appends sender, giving the trigger lane its own
// deduplicator and namespace budgets the first time a namespace-scoped sender
// joins. The caller holds m.mu.
func (m *Manager) addSenderLocked(sender Sender) {
	if namespaceScoped(sender) {
		if m.eventDeduplicator == nil {
			m.eventDeduplicator = NewAlertDeduplicator(config.AlertDeduplicationWindow)
		}
		if m.eventRateLimiter == nil {
			m.eventRateLimiter = NewNamespaceRateLimiter(config.AlertRateLimitPerMinute)
		}
		if m.issueRateLimiter == nil {
			m.issueRateLimiter = NewIssueEventRateLimiter(m.eventRateLimiter.limit)
		}
	}
	m.senders = append(m.senders, sender)
}

// EnsureEnabledWithSender guarantees the manager is active and includes the
// given sender, even when no external senders were configured (in which case
// NewManager returns a disabled manager).
func (m *Manager) EnsureEnabledWithSender(sender Sender) {
	if sender == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled {
		m.enabled = true
		if m.deduplicator == nil {
			m.deduplicator = NewAlertDeduplicator(config.AlertDeduplicationWindow)
		}
		if m.rateLimiter == nil {
			m.rateLimiter = NewNamespaceRateLimiter(config.AlertRateLimitPerMinute)
		}
		if m.nodeRateLimiter == nil {
			m.nodeRateLimiter = NewRateLimiter(config.AlertNodeRateLimitPerMinute)
		}
		if m.stopCh == nil {
			m.stopCh = make(chan struct{})
		}
		if m.cleanupTicker == nil {
			m.cleanupTicker = time.NewTicker(1 * time.Hour)
			m.wg.Add(1)
			go m.cleanupLoop()
		}
	}
	m.addSenderLocked(sender)
}

func (m *Manager) IsEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.enabled
}

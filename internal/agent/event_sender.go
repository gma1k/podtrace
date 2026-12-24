package agent

import (
	"context"
	"fmt"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gma1k/podtrace/internal/alerting"
)

// alertDropEventDuplicate is the alerts_rate_limited_total reason for an
// Event the sink did not write because the same alert was written moments
// before.
const alertDropEventDuplicate = "event_duplicate"

// alertEventSender is an alerting.Sender that records each alert as a
// Kubernetes Event on the alert's pod.
type alertEventSender struct {
	client   client.Client
	nowFn    func() time.Time
	throttle time.Duration

	throttled prometheus.Counter

	mu   sync.Mutex
	last map[string]time.Time
}

func newAlertEventSender(c client.Client) *alertEventSender {
	return &alertEventSender{
		client:   c,
		nowFn:    time.Now,
		throttle: 30 * time.Second,
		last:     map[string]time.Time{},
	}
}

// countThrottledIn counts each Event the throttle holds back in metrics.
func (s *alertEventSender) countThrottledIn(metrics *Metrics) *alertEventSender {
	if metrics != nil && metrics.AlertsRateLimited != nil {
		s.throttled = metrics.AlertsRateLimited.WithLabelValues(alertDropEventDuplicate)
	}
	return s
}

func (s *alertEventSender) Name() string { return "kubernetes-event" }

// NamespaceScoped marks the Event sink as writing only into the alert's own
// namespace, so the node-wide ceiling for external receivers never drops a
// flight-recorder trigger.
func (s *alertEventSender) NamespaceScoped() bool { return true }

// Send records the alert as an Event.
func (s *alertEventSender) Send(ctx context.Context, alert *alerting.Alert) error {
	alert.Sanitize()
	now := s.nowFn()
	event := alerting.BuildAlertEvent(alert, now)
	if event == nil {
		return nil
	}
	if s.throttledDuplicate(alert, now) {
		if s.throttled != nil {
			s.throttled.Inc()
		}
		return nil
	}
	s.bindToPod(ctx, event)
	if err := s.client.Create(ctx, event); err != nil {
		return fmt.Errorf("create alert Event for %s/%s: %w", alert.Namespace, alert.PodName, err)
	}
	return nil
}

// bindToPod fills in the pod's UID, which kubectl describe matches Events on:
// an Event that names its pod only by name is listed by kubectl get events
// and never under the pod.
func (s *alertEventSender) bindToPod(ctx context.Context, event *corev1.Event) {
	var pod corev1.Pod
	key := client.ObjectKey{Namespace: event.InvolvedObject.Namespace, Name: event.InvolvedObject.Name}
	if err := s.client.Get(ctx, key, &pod); err != nil {
		return
	}
	event.InvolvedObject.UID = pod.UID
	event.InvolvedObject.APIVersion = "v1"
}

// throttledDuplicate reports whether an identical alert was emitted within
// the throttle window, and otherwise records this emission.
func (s *alertEventSender) throttledDuplicate(alert *alerting.Alert, now time.Time) bool {
	key := alert.Namespace + "/" + alert.PodName + "|" + alert.Source + "|" + string(alert.Severity) + "|" + alert.ErrorCode +
		"|" + contextText(alert.Context, "container") + "|" + contextText(alert.Context, "resource")
	s.mu.Lock()
	defer s.mu.Unlock()
	if last, ok := s.last[key]; ok && now.Sub(last) < s.throttle {
		return true
	}
	s.last[key] = now
	for k, t := range s.last {
		if now.Sub(t) > 10*s.throttle {
			delete(s.last, k)
		}
	}
	return false
}

// contextText is alert context field name as text, or "" when it is unset.
func contextText(ctx map[string]interface{}, name string) string {
	v, ok := ctx[name]
	if !ok || v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

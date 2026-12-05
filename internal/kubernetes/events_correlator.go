package kubernetes

import (
	"context"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
)

type K8sEvent struct {
	Type      string
	Reason    string
	Message   string
	Timestamp time.Time
	Count     int32
}

// rewatchBackoff is how long the correlator waits before re-establishing
// a watch the API server closed.
var rewatchBackoff = 2 * time.Second

// maxSeenEvents bounds the (uid, resourceVersion) set that keeps a fresh
// watch, which replays every current Event, from recording them twice.
const maxSeenEvents = 1024

type EventsCorrelator struct {
	clientset kubernetes.Interface
	podName   string
	namespace string
	podUID    types.UID
	events    []*K8sEvent
	mu        sync.RWMutex

	eventWatcher watch.Interface
	lastRV       string
	seen         map[types.UID]string

	stopCh   chan struct{}
	stopOnce sync.Once
	cancel   context.CancelFunc
	watching sync.WaitGroup
}

func NewEventsCorrelator(clientset kubernetes.Interface, podName, namespace string) *EventsCorrelator {
	return &EventsCorrelator{
		clientset: clientset,
		podName:   podName,
		namespace: namespace,
		events:    make([]*K8sEvent, 0),
		seen:      map[types.UID]string{},
		stopCh:    make(chan struct{}),
	}
}

// ForPodUID narrows the correlator to one incarnation of the pod, so the
// Events of an earlier pod with the same name, such as a StatefulSet
// ordinal before it was recreated, stay out of the report.
func (ec *EventsCorrelator) ForPodUID(uid types.UID) *EventsCorrelator {
	ec.podUID = uid
	return ec
}

func IsPermissionError(err error) bool {
	return apierrors.IsForbidden(err)
}

func (ec *EventsCorrelator) Start(ctx context.Context) error {
	if ec.clientset == nil {
		return nil
	}

	watcher, err := ec.watch(ctx, "")
	if err != nil {
		return err
	}
	ec.setWatcher(watcher)

	watchCtx, cancel := context.WithCancel(ctx)
	ec.mu.Lock()
	ec.cancel = cancel
	ec.mu.Unlock()
	ec.watching.Go(func() { ec.watchEvents(watchCtx) })
	return nil
}

func (ec *EventsCorrelator) watch(ctx context.Context, resourceVersion string) (watch.Interface, error) {
	return ec.clientset.CoreV1().Events(ec.namespace).Watch(ctx, metav1.ListOptions{
		FieldSelector:   ec.fieldSelector(),
		ResourceVersion: resourceVersion,
	})
}

// fieldSelector matches Events about this pod only: by name alone, a
// Service, PVC or Job with the pod's name would be correlated too.
func (ec *EventsCorrelator) fieldSelector() string {
	selectors := []fields.Selector{
		fields.OneTermEqualSelector("involvedObject.kind", "Pod"),
		fields.OneTermEqualSelector("involvedObject.name", ec.podName),
	}
	if ec.podUID != "" {
		selectors = append(selectors, fields.OneTermEqualSelector("involvedObject.uid", string(ec.podUID)))
	}
	return fields.AndSelectors(selectors...).String()
}

// isAboutThisPod repeats the field selector's test, for API servers and
// fakes that do not apply it.
func (ec *EventsCorrelator) isAboutThisPod(ref corev1.ObjectReference) bool {
	if ref.Name != ec.podName || ref.Kind != "Pod" {
		return false
	}
	if ref.Namespace != "" && ec.namespace != "" && ref.Namespace != ec.namespace {
		return false
	}
	return ec.podUID == "" || ref.UID == "" || ref.UID == ec.podUID
}

func (ec *EventsCorrelator) setWatcher(w watch.Interface) {
	ec.mu.Lock()
	ec.eventWatcher = w
	ec.mu.Unlock()
}

func (ec *EventsCorrelator) currentWatcher() watch.Interface {
	ec.mu.RLock()
	defer ec.mu.RUnlock()
	return ec.eventWatcher
}

// watchEvents consumes the watch channel and re-establishes the watch
// whenever the server closes it, resuming from the last seen
// resourceVersion.
func (ec *EventsCorrelator) watchEvents(ctx context.Context) {
	defer func() {
		if w := ec.currentWatcher(); w != nil {
			w.Stop()
		}
	}()

	for {
		w := ec.currentWatcher()
		if w == nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ec.stopCh:
			return
		case event, ok := <-w.ResultChan():
			if !ok {
				if !ec.rewatch(ctx) {
					return
				}
				continue
			}

			if event.Type == watch.Error {
				ec.handleWatchError(event.Object)
				continue
			}
			if k8sEvent, ok := event.Object.(*corev1.Event); ok {
				ec.mu.Lock()
				ec.lastRV = k8sEvent.ResourceVersion
				ec.mu.Unlock()
				ec.addEvent(k8sEvent)
			}
		}
	}
}

// handleWatchError forgets the resume point when the server reports it has
// compacted past it.
func (ec *EventsCorrelator) handleWatchError(obj runtime.Object) {
	err := apierrors.FromObject(obj)
	if !apierrors.IsResourceExpired(err) && !apierrors.IsGone(err) {
		return
	}
	ec.mu.Lock()
	ec.lastRV = ""
	ec.mu.Unlock()
}

// rewatch replaces the closed watcher, retrying with backoff until it
// succeeds or the correlator is stopped. A "resource version too old"
// rejection falls back to a fresh watch.
func (ec *EventsCorrelator) rewatch(ctx context.Context) bool {
	for {
		select {
		case <-ctx.Done():
			return false
		case <-ec.stopCh:
			return false
		case <-time.After(rewatchBackoff):
		}

		ec.mu.RLock()
		rv := ec.lastRV
		ec.mu.RUnlock()

		w, err := ec.watch(ctx, rv)
		if err != nil && rv != "" && apierrors.IsResourceExpired(err) {
			w, err = ec.watch(ctx, "")
		}
		if err != nil {
			continue
		}
		ec.setWatcher(w)
		return true
	}
}

func (ec *EventsCorrelator) addEvent(event *corev1.Event) {
	if !ec.isAboutThisPod(event.InvolvedObject) {
		return
	}

	ec.mu.Lock()
	defer ec.mu.Unlock()

	if event.UID != "" {
		if rv, ok := ec.seen[event.UID]; ok && rv == event.ResourceVersion {
			return
		}
		if len(ec.seen) >= maxSeenEvents {
			clear(ec.seen)
		}
		if ec.seen == nil {
			ec.seen = map[types.UID]string{}
		}
		ec.seen[event.UID] = event.ResourceVersion
	}

	ts := event.FirstTimestamp.Time
	if ts.IsZero() {
		ts = event.EventTime.Time
	}
	if ts.IsZero() {
		ts = event.LastTimestamp.Time
	}
	count := event.Count
	if count == 0 && event.Series != nil {
		count = event.Series.Count
	}
	k8sEvent := &K8sEvent{
		Type:      event.Type,
		Reason:    event.Reason,
		Message:   event.Message,
		Timestamp: ts,
		Count:     count,
	}

	ec.events = append(ec.events, k8sEvent)

	maxEvents := 100
	if len(ec.events) > maxEvents {
		ec.events = ec.events[len(ec.events)-maxEvents:]
	}
}

func (ec *EventsCorrelator) GetEvents() []*K8sEvent {
	ec.mu.RLock()
	defer ec.mu.RUnlock()

	result := make([]*K8sEvent, len(ec.events))
	copy(result, ec.events)
	return result
}

// Stop ends the watch and returns once the watch goroutine has exited, so
// the events GetEvents returns afterwards are final. It is idempotent: a
// second call is a no-op instead of a panic on the already-closed channel.
func (ec *EventsCorrelator) Stop() {
	ec.stopOnce.Do(func() {
		close(ec.stopCh)
		ec.mu.RLock()
		cancel := ec.cancel
		ec.mu.RUnlock()
		if cancel != nil {
			cancel()
		}
		if w := ec.currentWatcher(); w != nil {
			w.Stop()
		}
	})
	ec.watching.Wait()
}

func (ec *EventsCorrelator) CorrelateWithAppEvents(appEventTime time.Time, window time.Duration) []*K8sEvent {
	ec.mu.RLock()
	defer ec.mu.RUnlock()

	var correlated []*K8sEvent
	windowStart := appEventTime.Add(-window)
	windowEnd := appEventTime.Add(window)

	for _, k8sEvent := range ec.events {
		if k8sEvent.Timestamp.After(windowStart) && k8sEvent.Timestamp.Before(windowEnd) {
			correlated = append(correlated, k8sEvent)
		}
	}

	return correlated
}

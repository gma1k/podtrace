package operator

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	kjson "sigs.k8s.io/json"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

const (
	cacheSyncWait = 100 * 365 * 24 * time.Hour

	defaultCacheSyncWatchdogDelay    = 2 * time.Minute
	defaultCacheSyncWatchdogInterval = 2 * time.Minute
	cacheSyncProbeTimeout            = time.Second
	undecodableScanPageSize          = 200
)

var (
	operatorCachesSynced = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "podtrace_operator",
		Name:      "caches_synced",
		Help: "1 when every watch the operator runs has synced, 0 while one " +
			"has not and the controllers that wait on it stay idle. Alert " +
			"on == 0 for 10m; the operator log names the object or watch.",
	})

	operatorUndecodableObjects = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "podtrace_operator",
		Name:      "undecodable_objects",
		Help: "Stored podtrace.io objects the operator cannot decode, by kind. " +
			"Each one holds the operator's controllers back until it is " +
			"fixed or deleted; the operator log names each object.",
	}, []string{"kind"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(operatorCachesSynced, operatorUndecodableObjects)
}

type cacheSyncChecker interface {
	WaitForCacheSync(ctx context.Context) bool
}

// cacheSyncWatchdog reports, by name, the stored objects that keep the
// operator's watches from syncing.
type cacheSyncWatchdog struct {
	Cache    cacheSyncChecker
	Reader   client.Reader
	Scheme   *runtime.Scheme
	Logger   logr.Logger
	Delay    time.Duration
	Interval time.Duration

	warned bool
}

// startCacheSyncWatchdog runs the watchdog for mgr until ctx ends.
func startCacheSyncWatchdog(ctx context.Context, mgr ctrl.Manager) *cacheSyncWatchdog {
	w := &cacheSyncWatchdog{
		Cache:  mgr.GetCache(),
		Reader: mgr.GetAPIReader(),
		Scheme: mgr.GetScheme(),
		Logger: ctrl.Log.WithName("cache-sync-watchdog"),
	}
	go w.Run(ctx)
	return w
}

func (w *cacheSyncWatchdog) Run(ctx context.Context) {
	delay := w.Delay
	if delay <= 0 {
		delay = defaultCacheSyncWatchdogDelay
	}
	interval := w.Interval
	if interval <= 0 {
		interval = defaultCacheSyncWatchdogInterval
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		w.check(ctx)
		timer.Reset(interval)
	}
}

func (w *cacheSyncWatchdog) check(ctx context.Context) {
	probeCtx, cancel := context.WithTimeout(ctx, cacheSyncProbeTimeout)
	synced := w.Cache.WaitForCacheSync(probeCtx)
	cancel()
	if synced {
		operatorCachesSynced.Set(1)
		operatorUndecodableObjects.Reset()
		if w.warned {
			w.Logger.Info("Operator caches synced; every controller is running")
			w.warned = false
		}
		return
	}
	operatorCachesSynced.Set(0)
	w.warned = true

	found, err := findUndecodableObjects(ctx, w.Reader, w.Scheme)
	if err != nil {
		w.Logger.Error(err, "Could not list every podtrace.io kind while looking for undecodable objects")
	}
	operatorUndecodableObjects.Reset()
	for _, obj := range found {
		operatorUndecodableObjects.WithLabelValues(obj.Kind).Inc()
		w.Logger.Error(obj.Err, "Operator cannot decode a stored object, so its controllers wait until the object "+
			"is fixed with kubectl edit or deleted, then start on their own",
			"kind", obj.Kind, "namespace", obj.Namespace, "name", obj.Name)
	}
	if len(found) == 0 {
		w.Logger.Error(nil, "Operator caches have not synced, so the controllers that wait on them stay idle; "+
			"the errors above from the failing watch name the cause, such as missing RBAC or a missing CRD")
	}
}

type undecodableObject struct {
	Kind      string
	Namespace string
	Name      string
	Err       error
}

// findUndecodableObjects lists every podtrace.io kind as unstructured, which
// always decodes, and reports each object the typed client would fail on.
func findUndecodableObjects(ctx context.Context, reader client.Reader, scheme *runtime.Scheme) ([]undecodableObject, error) {
	var found []undecodableObject
	var listErrs []string
	for _, kind := range podtraceKinds(scheme) {
		gvk := podtracev1alpha1.GroupVersion.WithKind(kind)
		continueToken := ""
		for {
			list := &unstructured.UnstructuredList{}
			list.SetGroupVersionKind(podtracev1alpha1.GroupVersion.WithKind(kind + "List"))
			if err := reader.List(ctx, list, client.Limit(undecodableScanPageSize), client.Continue(continueToken)); err != nil {
				listErrs = append(listErrs, fmt.Sprintf("%s: %v", kind, err))
				break
			}
			for i := range list.Items {
				if err := decodeTyped(scheme, gvk, &list.Items[i]); err != nil {
					found = append(found, undecodableObject{
						Kind:      kind,
						Namespace: list.Items[i].GetNamespace(),
						Name:      list.Items[i].GetName(),
						Err:       err,
					})
				}
			}
			continueToken = list.GetContinue()
			if continueToken == "" {
				break
			}
		}
	}
	if len(listErrs) > 0 {
		return found, fmt.Errorf("list: %s", strings.Join(listErrs, "; "))
	}
	return found, nil
}

// decodeTyped decodes the object the way the typed client does: its JSON
// into the registered Go type.
func decodeTyped(scheme *runtime.Scheme, gvk schema.GroupVersionKind, item *unstructured.Unstructured) error {
	typed, err := scheme.New(gvk)
	if err != nil {
		return err
	}
	data, err := item.MarshalJSON()
	if err != nil {
		return err
	}
	return kjson.UnmarshalCaseSensitivePreserveInts(data, typed)
}

// podtraceKinds returns the podtrace.io kinds that have a List type, in a
// stable order.
func podtraceKinds(scheme *runtime.Scheme) []string {
	known := scheme.KnownTypes(podtracev1alpha1.GroupVersion)
	var kinds []string
	for name := range known {
		base, isList := strings.CutSuffix(name, "List")
		if !isList || base == "" {
			continue
		}
		if _, ok := known[base]; ok {
			kinds = append(kinds, base)
		}
	}
	sort.Strings(kinds)
	return kinds
}

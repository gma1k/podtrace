package operator

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

type stubSyncChecker struct {
	synced atomic.Bool
	calls  atomic.Int32
}

func (s *stubSyncChecker) WaitForCacheSync(context.Context) bool {
	s.calls.Add(1)
	return s.synced.Load()
}

type pagedReader struct {
	pages   map[string][][]map[string]interface{}
	failFor map[string]error
}

func (r *pagedReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return errors.New("not used")
}

func (r *pagedReader) List(_ context.Context, list client.ObjectList, opts ...client.ListOption) error {
	u := list.(*unstructured.UnstructuredList)
	kind := strings.TrimSuffix(u.GetKind(), "List")
	if err := r.failFor[kind]; err != nil {
		return err
	}
	o := &client.ListOptions{}
	o.ApplyOptions(opts)
	page := 0
	if o.Continue != "" {
		page = int(o.Continue[0] - '0')
	}
	pages := r.pages[kind]
	if page >= len(pages) {
		return nil
	}
	for _, obj := range pages[page] {
		u.Items = append(u.Items, unstructured.Unstructured{Object: obj})
	}
	if page+1 < len(pages) {
		u.SetContinue(string(rune('0' + page + 1)))
	}
	return nil
}

func sessionObject(namespace, name, duration string) map[string]interface{} {
	return map[string]interface{}{
		"apiVersion": podtracev1alpha1.GroupVersion.String(),
		"kind":       "PodTraceSession",
		"metadata":   map[string]interface{}{"namespace": namespace, "name": name},
		"spec":       map[string]interface{}{"duration": duration},
	}
}

type capturedLog struct {
	mu    sync.Mutex
	lines []string
}

func (c *capturedLog) logger() logr.Logger {
	return funcr.New(func(prefix, args string) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.lines = append(c.lines, args)
	}, funcr.Options{})
}

func (c *capturedLog) contains(s string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, line := range c.lines {
		if strings.Contains(line, s) {
			n++
		}
	}
	return n
}

func TestManagerOptionsWaitForCacheSyncInsteadOfExiting(t *testing.T) {
	opts := DefaultOptions()
	opts.WebhookCertDir = ""
	got := managerOptions(opts, newOperatorScheme(t), http.NotFoundHandler())
	if got.Controller.CacheSyncTimeout != cacheSyncWait {
		t.Fatalf("CacheSyncTimeout = %v, want %v", got.Controller.CacheSyncTimeout, cacheSyncWait)
	}
	if cacheSyncWait < 50*365*24*time.Hour {
		t.Fatalf("cacheSyncWait = %v is short enough for the manager to exit", cacheSyncWait)
	}
}

func TestPodtraceKindsListsEveryKindWithAList(t *testing.T) {
	got := podtraceKinds(newOperatorScheme(t))
	want := []string{"ApplicationTrace", "ExporterConfig", "PodTrace", "PodTraceSchedule", "PodTraceSession", "TracerConfig"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("kinds = %v, want %v", got, want)
	}
}

func TestPodtraceKindsSkipsListsWithoutAnObjectKind(t *testing.T) {
	s := runtime.NewScheme()
	gv := podtracev1alpha1.GroupVersion
	s.AddKnownTypeWithName(gv.WithKind("List"), &podtracev1alpha1.PodTraceList{})
	s.AddKnownTypeWithName(gv.WithKind("OrphanList"), &podtracev1alpha1.PodTraceList{})
	s.AddKnownTypeWithName(gv.WithKind("PodTrace"), &podtracev1alpha1.PodTrace{})
	s.AddKnownTypeWithName(gv.WithKind("PodTraceList"), &podtracev1alpha1.PodTraceList{})
	if got := podtraceKinds(s); !reflect.DeepEqual(got, []string{"PodTrace"}) {
		t.Fatalf("kinds = %v, want [PodTrace]", got)
	}
}

func TestFindUndecodableObjectsNamesEachBadObjectAcrossPages(t *testing.T) {
	reader := &pagedReader{
		pages: map[string][][]map[string]interface{}{
			"PodTraceSession": {
				{sessionObject("team-a", "good", "30s")},
				{sessionObject("team-a", "bad", "abc"), sessionObject("team-b", "fine", "1m")},
			},
		},
		failFor: map[string]error{"TracerConfig": errors.New("forbidden")},
	}
	found, err := findUndecodableObjects(context.Background(), reader, newOperatorScheme(t))
	if err == nil || !strings.Contains(err.Error(), "TracerConfig: forbidden") {
		t.Fatalf("err = %v, want the TracerConfig list failure", err)
	}
	if len(found) != 1 {
		t.Fatalf("found = %+v, want one object", found)
	}
	if found[0].Kind != "PodTraceSession" || found[0].Namespace != "team-a" || found[0].Name != "bad" || found[0].Err == nil {
		t.Fatalf("found = %+v, want team-a/bad with its decode error", found[0])
	}
}

func TestFindUndecodableObjectsCleanCluster(t *testing.T) {
	reader := &pagedReader{pages: map[string][][]map[string]interface{}{
		"PodTraceSession": {{sessionObject("team-a", "good", "30s")}},
	}}
	found, err := findUndecodableObjects(context.Background(), reader, newOperatorScheme(t))
	if err != nil || len(found) != 0 {
		t.Fatalf("found = %+v, err = %v, want nothing", found, err)
	}
}

func TestDecodeTypedRejectsUnknownKindAndUnencodableObject(t *testing.T) {
	scheme := newOperatorScheme(t)
	unknown := schema.GroupVersionKind{Group: "podtrace.io", Version: "v1alpha1", Kind: "Nope"}
	if err := decodeTyped(scheme, unknown, &unstructured.Unstructured{Object: map[string]interface{}{}}); err == nil {
		t.Fatal("an unregistered kind must fail")
	}
	gvk := podtracev1alpha1.GroupVersion.WithKind("PodTraceSession")
	item := &unstructured.Unstructured{Object: map[string]interface{}{"spec": make(chan int)}}
	if err := decodeTyped(scheme, gvk, item); err == nil {
		t.Fatal("an object that cannot be encoded must fail")
	}
}

func TestWatchdogReportsBadObjectThenRecovery(t *testing.T) {
	logs := &capturedLog{}
	cache := &stubSyncChecker{}
	w := &cacheSyncWatchdog{
		Cache: cache,
		Reader: &pagedReader{pages: map[string][][]map[string]interface{}{
			"PodTraceSession": {{sessionObject("team-a", "bad", "abc")}},
		}},
		Scheme: newOperatorScheme(t),
		Logger: logs.logger(),
	}

	w.check(context.Background())
	if v := testutil.ToFloat64(operatorCachesSynced); v != 0 {
		t.Fatalf("caches_synced = %v, want 0", v)
	}
	if v := testutil.ToFloat64(operatorUndecodableObjects.WithLabelValues("PodTraceSession")); v != 1 {
		t.Fatalf("undecodable_objects{PodTraceSession} = %v, want 1", v)
	}
	if logs.contains(`"name"="bad"`) != 1 {
		t.Fatalf("log must name the bad object: %v", logs.lines)
	}

	cache.synced.Store(true)
	w.check(context.Background())
	w.check(context.Background())
	if v := testutil.ToFloat64(operatorCachesSynced); v != 1 {
		t.Fatalf("caches_synced = %v, want 1", v)
	}
	if n := testutil.CollectAndCount(operatorUndecodableObjects); n != 0 {
		t.Fatalf("undecodable_objects has %d series after recovery, want 0", n)
	}
	if n := logs.contains("every controller is running"); n != 1 {
		t.Fatalf("recovery logged %d times, want once", n)
	}
}

func TestWatchdogReportsStallWithoutBadObjects(t *testing.T) {
	logs := &capturedLog{}
	w := &cacheSyncWatchdog{
		Cache:  &stubSyncChecker{},
		Reader: &pagedReader{failFor: map[string]error{"PodTrace": errors.New("forbidden")}},
		Scheme: newOperatorScheme(t),
		Logger: logs.logger(),
	}
	w.check(context.Background())
	if logs.contains("Could not list every podtrace.io kind") != 1 {
		t.Fatalf("list failure must be logged: %v", logs.lines)
	}
	if logs.contains("missing RBAC or a missing CRD") != 1 {
		t.Fatalf("stall without a bad object must be logged: %v", logs.lines)
	}
}

func TestWatchdogRunChecksRepeatedlyUntilCancelled(t *testing.T) {
	cache := &stubSyncChecker{}
	cache.synced.Store(true)
	w := &cacheSyncWatchdog{
		Cache:    cache,
		Reader:   &pagedReader{},
		Scheme:   newOperatorScheme(t),
		Logger:   logr.Discard(),
		Delay:    time.Millisecond,
		Interval: time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		w.Run(ctx)
		close(done)
	}()
	deadline := time.After(5 * time.Second)
	for cache.calls.Load() < 2 {
		select {
		case <-deadline:
			t.Fatal("watchdog did not check twice")
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	<-done
}

func TestWatchdogRunUsesDefaultsAndStopsBeforeFirstCheck(t *testing.T) {
	cache := &stubSyncChecker{}
	w := &cacheSyncWatchdog{Cache: cache, Logger: logr.Discard()}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w.Run(ctx)
	if cache.calls.Load() != 0 {
		t.Fatal("a cancelled watchdog must not check")
	}
}

func TestStartCacheSyncWatchdogWatchesTheManager(t *testing.T) {
	mgr := newUnstartedManager(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := startCacheSyncWatchdog(ctx, mgr)
	if w.Cache != mgr.GetCache() || w.Reader != mgr.GetAPIReader() || w.Scheme != mgr.GetScheme() {
		t.Fatal("the watchdog must read the manager's cache, API reader and scheme")
	}
}

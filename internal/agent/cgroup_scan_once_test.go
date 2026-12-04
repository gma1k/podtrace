package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/sysfs"
	"github.com/gma1k/podtrace/pkg/tracer"
)

func busyPodCgroupTree(t *testing.T, processes int) string {
	t.Helper()
	base := t.TempDir()
	saved := config.CgroupBasePath
	config.SetCgroupBasePath(base)
	sysfs.ResetForTesting()
	t.Cleanup(func() {
		config.SetCgroupBasePath(saved)
		sysfs.ResetForTesting()
	})
	root := filepath.Join(base, "kubepods.slice")
	podSlice := filepath.Join(root, "kubepods-besteffort.slice",
		"kubepods-besteffort-pod"+strings.ReplaceAll(testPodUID, "-", "_")+".slice")
	container := filepath.Join(podSlice, "cri-containerd-abc123.scope")
	if err := os.MkdirAll(container, 0o700); err != nil {
		t.Fatal(err)
	}
	var procs strings.Builder
	for pid := 1; pid <= processes; pid++ {
		fmt.Fprintf(&procs, "%d\n", pid)
	}
	if err := os.WriteFile(filepath.Join(container, "cgroup.procs"), []byte(procs.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	withKubepodsRoot(t, root)
	return root
}

func TestOneReconcileScansAPodOnceWhateverNumberOfPodTracesSelectIt(t *testing.T) {
	const node, sysNS, ns, podTraces, processes = "node-1", "podtrace-system", "team-a", 20, 30
	busyPodCgroupTree(t, processes)
	var reads atomic.Int64
	orig := processStartTimeOf
	processStartTimeOf = func(pid uint32) (uint64, bool) {
		reads.Add(1)
		return uint64(pid), true
	}
	t.Cleanup(func() { processStartTimeOf = orig })

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "busy", Namespace: ns, UID: types.UID(testPodUID), Labels: map[string]string{"app": "busy"}},
		Spec:       corev1.PodSpec{NodeName: node},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			QOSClass:          corev1.PodQOSBestEffort,
			ContainerStatuses: []corev1.ContainerStatus{{Name: "app", ContainerID: "containerd://abc123"}},
		},
	}
	objects := []client.Object{pod}
	for i := 0; i < podTraces; i++ {
		uid := types.UID(fmt.Sprintf("pt-uid-%d", i))
		objects = append(objects,
			&podtracev1alpha1.PodTrace{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("pt-%d", i), Namespace: ns, UID: uid},
				Spec:       podtracev1alpha1.PodTraceSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "busy"}}},
			},
			makeBundleCM(sysNS, uid, "1"))
	}
	r := &AgentReconciler{
		Client:          fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(objects...).Build(),
		NodeName:        node,
		SystemNamespace: sysNS,
		Router:          NewRouter(nil),
		TargetsCh:       make(chan tracer.TargetSet, 1),
		ExporterBuilder: func(*BundlePayload, CRKey) (tracer.Exporter, error) { return &fakeExporter{}, nil },
		exporterCache:   map[CRKey]cachedExporter{},
	}
	r.CgroupResolver = r.resolveScannedCgroupIDs
	r.PodAttributor = r.scannedPodCgroups

	if _, err := r.Reconcile(context.Background(), ctrl.Request{}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if got := reads.Load(); got != processes {
		t.Fatalf("one reconcile read %d process start times, want %d: the pod was scanned once per PodTrace", got, processes)
	}
	rules := r.Router.RulesSnapshot()
	if len(rules) != podTraces {
		t.Fatalf("published %d rules, want %d", len(rules), podTraces)
	}
	for _, rule := range rules {
		if rule.Err != nil || len(rule.CgroupIDs) != 2 {
			t.Fatalf("rule %s = %d cgroups, err %v; want the pod and its container", rule.Key, len(rule.CgroupIDs), rule.Err)
		}
	}
	if r.cgroupScan != nil {
		t.Error("the reconcile's scan outlived the reconcile")
	}

	reads.Store(0)
	if _, err := r.Reconcile(context.Background(), ctrl.Request{}); err != nil {
		t.Fatalf("second Reconcile: %v", err)
	}
	if got := reads.Load(); got != processes {
		t.Fatalf("the next reconcile read %d start times, want a fresh scan of %d", got, processes)
	}
}

func TestTheDefaultResolversScanOutsideAReconcile(t *testing.T) {
	busyPodCgroupTree(t, 1)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "ns", UID: types.UID(testPodUID)},
		Status: corev1.PodStatus{QOSClass: corev1.PodQOSBestEffort,
			ContainerStatuses: []corev1.ContainerStatus{{Name: "app", ContainerID: "containerd://abc123"}}},
	}
	r := &AgentReconciler{}
	ids, err := r.resolveScannedCgroupIDs([]*corev1.Pod{pod}, "app")
	if err != nil || len(ids) != 1 {
		t.Fatalf("resolveScannedCgroupIDs = %v, %v; want the app container", ids, err)
	}
	if entries := r.scannedPodCgroups([]*corev1.Pod{pod}); len(entries) != 2 {
		t.Fatalf("scannedPodCgroups = %d entries, want 2", len(entries))
	}
}

func TestAScanWithoutAKubepodsRootFindsNothing(t *testing.T) {
	withKubepodsRoot(t, filepath.Join(t.TempDir(), "missing"))
	scan := newPodCgroupScan()
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: types.UID(testPodUID)}}
	if got := scan.entries([]*corev1.Pod{pod}); got != nil {
		t.Fatalf("entries = %v, want none", got)
	}
	if got := scan.entries([]*corev1.Pod{pod}); got != nil || !scan.rootFound {
		t.Fatalf("second lookup = %v, root remembered %v", got, scan.rootFound)
	}
}

func TestAPodWhoseCgroupCannotBeListedKeepsItsPodLevelEntry(t *testing.T) {
	root := filepath.Join(t.TempDir(), "kubepods")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: types.UID(testPodUID)}}
	path := filepath.Join(root, "pod"+testPodUID)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	entries := scanOnePodCgroups(pod, root)
	if len(entries) != 1 || entries[0].CgroupPath != path {
		t.Fatalf("entries = %+v, want only the pod-level cgroup", entries)
	}
}

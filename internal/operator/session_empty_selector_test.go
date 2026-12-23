package operator

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func emptySelectorSession() *podtracev1alpha1.PodTraceSession {
	return &podtracev1alpha1.PodTraceSession{
		ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "team-a"},
		Spec: podtracev1alpha1.PodTraceSessionSpec{
			Selector:          &metav1.LabelSelector{MatchLabels: map[string]string{}},
			NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "app"}},
		},
	}
}

func TestAStoredEmptySelectorTargetsNoPods(t *testing.T) {
	scheme := newOperatorScheme(t)
	granted := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:        "team-b",
		Labels:      map[string]string{"tier": "app"},
		Annotations: map[string]string{podtracev1alpha1.AllowTracingFromAnnotation: "team-a"},
	}}
	pods := []*corev1.Pod{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "own", Namespace: "team-a"},
			Spec:       corev1.PodSpec{NodeName: "node-1"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "granted", Namespace: "team-b"},
			Spec:       corev1.PodSpec{NodeName: "node-2"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(granted, pods[0], pods[1]).Build()
	r := &PodTraceSessionReconciler{Client: c, Scheme: scheme}
	s := emptySelectorSession()

	targets, err := r.resolveSessionTargets(context.Background(), s)
	if err != nil {
		t.Fatalf("resolveSessionTargets: %v", err)
	}
	if len(targets.Nodes) != 0 || len(targets.Namespaces) != 0 {
		t.Fatalf("an empty selector targeted nodes %v in namespaces %v", targets.Nodes, targets.Namespaces)
	}
	if got := sessionPodNamespaces(s, sessionTargets{Namespaces: []string{"team-b"}}); len(got) != 0 {
		t.Fatalf("an empty selector granted pod reads in %v", got)
	}
	args := buildDiagnoseArgs(s, sessionTargets{Namespaces: []string{"team-b"}}, time.Minute)
	if slices.Contains(args, "--pod-selector") || slices.Contains(args, "--all-in-namespace") {
		t.Fatalf("an empty selector reached the in-Job CLI as %v", args)
	}
}

func TestAStoredSessionWithNothingToTraceFailsWithAReason(t *testing.T) {
	for name, spec := range map[string]podtracev1alpha1.PodTraceSessionSpec{
		"empty selector": {Selector: &metav1.LabelSelector{}},
		"empty podRefs":  {PodRefs: []podtracev1alpha1.PodRef{}},
	} {
		t.Run(name, func(t *testing.T) {
			scheme := newOperatorScheme(t)
			spec.Duration = metav1.Duration{Duration: time.Minute}
			s := &podtracev1alpha1.PodTraceSession{
				ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "team-a", Finalizers: []string{FinalizerCleanup}},
				Spec:       spec,
			}
			c := fake.NewClientBuilder().WithScheme(scheme).
				WithStatusSubresource(&podtracev1alpha1.PodTraceSession{}).
				WithObjects(s).Build()
			r := &PodTraceSessionReconciler{Client: c, Scheme: scheme, SystemNamespace: "podtrace-system"}
			if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "s", Namespace: "team-a"}}); err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
			var got podtracev1alpha1.PodTraceSession
			if err := c.Get(context.Background(), types.NamespacedName{Name: "s", Namespace: "team-a"}, &got); err != nil {
				t.Fatal(err)
			}
			degraded := findCondition(got.Status.Conditions, ConditionDegraded)
			if got.Status.State != podtracev1alpha1.SessionStateFailed || degraded == nil || degraded.Reason != "NoTargets" {
				t.Fatalf("state %q, Degraded %+v; want Failed with reason NoTargets", got.Status.State, degraded)
			}
			var jobs batchv1.JobList
			if err := c.List(context.Background(), &jobs); err != nil || len(jobs.Items) != 0 {
				t.Fatalf("jobs = %d, err %v; want none", len(jobs.Items), err)
			}
		})
	}
}

func TestTheFinalizerIsWrittenWithoutResendingTheSpec(t *testing.T) {
	for _, deleting := range []bool{false, true} {
		scheme := newOperatorScheme(t)
		s := &podtracev1alpha1.PodTraceSession{
			ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "team-a"},
			Spec:       podtracev1alpha1.PodTraceSessionSpec{PodRefs: []podtracev1alpha1.PodRef{}, Duration: metav1.Duration{Duration: time.Minute}},
		}
		if deleting {
			now := metav1.Now()
			s.DeletionTimestamp = &now
			s.Finalizers = []string{FinalizerCleanup}
		}
		var patches []map[string]any
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s).
			WithInterceptorFuncs(interceptor.Funcs{
				Update: func(context.Context, client.WithWatch, client.Object, ...client.UpdateOption) error {
					t.Fatal("the finalizer was written with an Update of the whole object")
					return nil
				},
				Patch: func(ctx context.Context, cl client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
					data, err := patch.Data(obj)
					if err != nil {
						return err
					}
					var body map[string]any
					if err := json.Unmarshal(data, &body); err != nil {
						return err
					}
					patches = append(patches, body)
					return cl.Patch(ctx, obj, patch, opts...)
				},
			}).Build()
		r := &PodTraceSessionReconciler{Client: c, Scheme: scheme, SystemNamespace: "podtrace-system"}
		if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "s", Namespace: "team-a"}}); err != nil {
			t.Fatalf("deleting=%v: Reconcile: %v", deleting, err)
		}
		if len(patches) != 1 {
			t.Fatalf("deleting=%v: patches = %v, want one", deleting, patches)
		}
		metadata, _ := patches[0]["metadata"].(map[string]any)
		if len(patches[0]) != 1 || metadata == nil || metadata["resourceVersion"] == nil {
			t.Fatalf("deleting=%v: patch %v must carry only metadata, with the resourceVersion", deleting, patches[0])
		}
		if _, ok := metadata["finalizers"]; !ok {
			t.Fatalf("deleting=%v: patch %v does not set the finalizers", deleting, patches[0])
		}
	}
}

func TestPodTraceFinalizerIsWrittenWithoutResendingTheSpec(t *testing.T) {
	scheme := newOperatorScheme(t)
	pt := &podtracev1alpha1.PodTrace{
		ObjectMeta: metav1.ObjectMeta{Name: "pt", Namespace: "team-a"},
		Spec:       podtracev1alpha1.PodTraceSpec{Selector: &metav1.LabelSelector{}},
	}
	var patched bool
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pt).
		WithInterceptorFuncs(interceptor.Funcs{
			Update: func(context.Context, client.WithWatch, client.Object, ...client.UpdateOption) error {
				t.Fatal("the finalizer was written with an Update of the whole object")
				return nil
			},
			Patch: func(ctx context.Context, cl client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				data, err := patch.Data(obj)
				if err != nil {
					return err
				}
				var body map[string]any
				if err := json.Unmarshal(data, &body); err != nil {
					return err
				}
				if _, spec := body["spec"]; spec {
					t.Fatalf("the finalizer patch resent the spec: %s", data)
				}
				patched = true
				return cl.Patch(ctx, obj, patch, opts...)
			},
		}).Build()
	r := &PodTraceReconciler{Client: c, Scheme: scheme, SystemNamespace: "podtrace-system"}
	res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "pt", Namespace: "team-a"}})
	if err != nil || !patched || res.RequeueAfter <= 0 {
		t.Fatalf("res %+v, err %v, patched %v", res, err, patched)
	}
}

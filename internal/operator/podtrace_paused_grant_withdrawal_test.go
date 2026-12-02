package operator

import (
	"context"
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func pausedCrossNamespaceTrace(selector *metav1.LabelSelector) *podtracev1alpha1.PodTrace {
	return ptMoreTrace(func(pt *podtracev1alpha1.PodTrace) {
		pt.Spec.Paused = true
		pt.Spec.NamespaceSelector = selector
	})
}

func teamBSelector() *metav1.LabelSelector {
	return &metav1.LabelSelector{MatchLabels: map[string]string{"team": "b"}}
}

func tenantBNamespace(grants bool) *corev1.Namespace {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant-b", Labels: map[string]string{"team": "b"}}}
	if grants {
		ns.Annotations = map[string]string{podtracev1alpha1.AllowTracingFromAnnotation: "default"}
	}
	return ns
}

func pausedReconciler(t *testing.T, funcs interceptor.Funcs, objects ...client.Object) *PodTraceReconciler {
	t.Helper()
	scheme := newOperatorScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&podtracev1alpha1.PodTrace{}).
		WithObjects(objects...).WithInterceptorFuncs(funcs).Build()
	return &PodTraceReconciler{Client: c, Scheme: scheme, SystemNamespace: ptMoreSysNS}
}

func pausedTraceStatus(t *testing.T, r *PodTraceReconciler) podtracev1alpha1.PodTrace {
	t.Helper()
	var got podtracev1alpha1.PodTrace
	if err := r.Get(context.Background(), types.NamespacedName{Name: "pt", Namespace: "default"}, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestAPausedPodTraceLosesABundleThatOutlivedItsGrant(t *testing.T) {
	pt := pausedCrossNamespaceTrace(teamBSelector())
	r := pausedReconciler(t, interceptor.Funcs{}, append([]client.Object{pt, tenantBNamespace(false)}, existingBundle(pt, ptMoreSysNS)...)...)

	if _, err := ptMoreReconcile(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if left := bundleObjectsLeft(t, r.Client); left != 0 {
		t.Fatalf("%d bundle object(s) still target the namespace that withdrew its grant; unpausing would trace it", left)
	}
	got := pausedTraceStatus(t, r)
	if !meta.IsStatusConditionTrue(got.Status.Conditions, ConditionPaused) {
		t.Error("the PodTrace must still report Paused")
	}
	if cond := meta.FindStatusCondition(got.Status.Conditions, ConditionReconciled); cond == nil || cond.Reason != "CrossNamespaceGrantRevoked" {
		t.Errorf("Reconciled = %+v, want CrossNamespaceGrantRevoked", cond)
	}
}

func TestAPausedPodTraceKeepsABundleStillGranted(t *testing.T) {
	pt := pausedCrossNamespaceTrace(teamBSelector())
	r := pausedReconciler(t, interceptor.Funcs{}, append([]client.Object{pt, tenantBNamespace(true)}, existingBundle(pt, ptMoreSysNS)...)...)

	if _, err := ptMoreReconcile(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if left := bundleObjectsLeft(t, r.Client); left != 2 {
		t.Fatalf("%d bundle object(s) left, want both; unpausing would start with a gap", left)
	}
}

func TestAPausedPodTraceWithAnUnparsableSelectorGrantsNothing(t *testing.T) {
	pt := pausedCrossNamespaceTrace(&metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "team", Operator: "Bogus"}}})
	r := pausedReconciler(t, interceptor.Funcs{}, append([]client.Object{pt, tenantBNamespace(true)}, existingBundle(pt, ptMoreSysNS)...)...)

	if _, err := ptMoreReconcile(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if left := bundleObjectsLeft(t, r.Client); left != 0 {
		t.Fatalf("%d bundle object(s) left; a selector that does not parse grants no foreign namespace", left)
	}
}

func TestAPausedPodTraceGrantCheckFailureIsRetried(t *testing.T) {
	for name, failing := range map[string]client.ObjectList{
		"namespaces":    &corev1.NamespaceList{},
		"tracerconfigs": &podtracev1alpha1.TracerConfigList{},
	} {
		t.Run(name, func(t *testing.T) {
			pt := pausedCrossNamespaceTrace(teamBSelector())
			r := pausedReconciler(t, interceptor.Funcs{
				List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					if sameListKind(list, failing) {
						return errors.New("apiserver down")
					}
					return cl.List(ctx, list, opts...)
				},
			}, append([]client.Object{pt, tenantBNamespace(false)}, existingBundle(pt, ptMoreSysNS)...)...)

			if _, err := ptMoreReconcile(t, r); err == nil {
				t.Fatal("a failed grant check must be retried, not taken as still granted")
			}
		})
	}
}

func sameListKind(a, b client.ObjectList) bool {
	switch b.(type) {
	case *corev1.NamespaceList:
		_, ok := a.(*corev1.NamespaceList)
		return ok
	case *podtracev1alpha1.TracerConfigList:
		_, ok := a.(*podtracev1alpha1.TracerConfigList)
		return ok
	}
	return false
}

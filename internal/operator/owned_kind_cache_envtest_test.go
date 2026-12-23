//go:build envtest
// +build envtest

package operator

import (
	"context"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func tenantObjects(ns, name string, labels map[string]string) []client.Object {
	meta := func() metav1.ObjectMeta {
		return metav1.ObjectMeta{
			Name: name, Namespace: ns, Labels: labels,
			Annotations: map[string]string{"padding": strings.Repeat("x", 200*1024)},
		}
	}
	podSpec := corev1.PodSpec{
		RestartPolicy: corev1.RestartPolicyNever,
		Containers:    []corev1.Container{{Name: "c", Image: "busybox"}},
	}
	selector := &metav1.LabelSelector{MatchLabels: map[string]string{"app": name}}
	template := corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: selector.MatchLabels}, Spec: podSpec}
	daemonTemplate := *template.DeepCopy()
	daemonTemplate.Spec.RestartPolicy = corev1.RestartPolicyAlways
	return []client.Object{
		&corev1.ServiceAccount{ObjectMeta: meta()},
		&rbacv1.Role{ObjectMeta: meta()},
		&rbacv1.RoleBinding{ObjectMeta: meta(), RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name}},
		&appsv1.DaemonSet{ObjectMeta: meta(), Spec: appsv1.DaemonSetSpec{Selector: selector, Template: daemonTemplate}},
		&batchv1.Job{ObjectMeta: meta(), Spec: batchv1.JobSpec{Template: template}},
	}
}

func TestEnvtestTheOperatorCachesOnlyItsOwnObjectsOfTheKindsItCreates(t *testing.T) {
	mgr := startedProductionCacheManager(t)
	ns := freshNamespace(t)
	ctx := context.Background()
	for _, obj := range append(tenantObjects(ns, "tenant", nil),
		tenantObjects(ns, "operator", map[string]string{LabelManagedBy: ManagedByValue})...) {
		if err := testClient.Create(ctx, obj); err != nil {
			t.Fatalf("create %T: %v", obj, err)
		}
	}

	for _, obj := range tenantObjects(ns, "operator", nil) {
		eventuallyCached(t, mgr, client.ObjectKeyFromObject(obj), obj)
	}
	for _, obj := range tenantObjects(ns, "tenant", nil) {
		if err := mgr.GetCache().Get(ctx, client.ObjectKeyFromObject(obj), obj); !apierrors.IsNotFound(err) {
			t.Errorf("a tenant's %T without the operator's label is cached: %v", obj, err)
		}
	}
	var role rbacv1.Role
	eventuallyCached(t, mgr, client.ObjectKey{Namespace: ns, Name: "operator"}, &role)
	if role.ManagedFields != nil {
		t.Error("cached objects keep their managedFields")
	}
}

func TestEnvtestTheOperatorCachesATrimmedPod(t *testing.T) {
	mgr := startedProductionCacheManager(t)
	ns := freshNamespace(t)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "fat", Namespace: ns, Labels: map[string]string{"app": "fat"},
			Annotations: map[string]string{"padding": strings.Repeat("x", 200*1024)},
		},
		Spec: corev1.PodSpec{
			NodeName: "n1",
			Containers: []corev1.Container{{
				Name: "c", Image: "busybox",
				Env: []corev1.EnvVar{{Name: "BIG", Value: strings.Repeat("e", 200*1024)}},
			}},
		},
	}
	if err := testClient.Create(context.Background(), pod); err != nil {
		t.Fatalf("create Pod: %v", err)
	}

	var cached corev1.Pod
	eventuallyCached(t, mgr, client.ObjectKeyFromObject(pod), &cached)
	if cached.Annotations != nil || cached.Spec.Containers[0].Env != nil || cached.ManagedFields != nil {
		t.Error("the cached Pod keeps its annotations, environment or managedFields")
	}
	if cached.Labels["app"] != "fat" || cached.Spec.NodeName != "n1" || cached.Spec.Containers[0].Name != "c" {
		t.Errorf("the cached Pod lost what the operator reads: %+v", cached)
	}
}

func TestEnvtestAnAgentNetworkPolicyWithoutTheOperatorsLabelIsAdoptedAndTheFleetDeploys(t *testing.T) {
	mgr := startedProductionCacheManager(t)
	ns := freshNamespace(t)
	ctx := context.Background()
	name := strings.TrimRight(strings.ReplaceAll(ns, "-ns", "")[:min(len(ns)-3, podtracev1alpha1.MaxTracerConfigNameLength)], "-")
	tc := &podtracev1alpha1.TracerConfig{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       podtracev1alpha1.TracerConfigSpec{Image: "ghcr.io/gma1k/podtrace:test", SystemNamespace: ns},
	}
	if err := testClient.Create(ctx, tc); err != nil {
		t.Fatalf("create TracerConfig: %v", err)
	}
	t.Cleanup(func() { _ = testClient.Delete(context.Background(), tc) })
	handMade := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: AgentDaemonSetName(name), Namespace: ns},
		Spec:       networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{}},
	}
	if err := testClient.Create(ctx, handMade); err != nil {
		t.Fatalf("create NetworkPolicy: %v", err)
	}
	eventuallyCached(t, mgr, client.ObjectKeyFromObject(tc), &podtracev1alpha1.TracerConfig{})

	policy := mustParsePolicyEnvtest(t)
	r := &TracerConfigReconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: testScheme,
		SystemNamespace: "podtrace-system", NetworkPolicy: policy,
	}
	reconcileCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := r.Reconcile(reconcileCtx, ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	var np networkingv1.NetworkPolicy
	if err := testClient.Get(ctx, client.ObjectKeyFromObject(handMade), &np); err != nil {
		t.Fatal(err)
	}
	if np.Labels[LabelManagedBy] != ManagedByValue || len(np.Spec.Ingress) != 4 {
		t.Errorf("the NetworkPolicy was not adopted: labels %v, %d ingress rules", np.Labels, len(np.Spec.Ingress))
	}
	var ds appsv1.DaemonSet
	if err := testClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: AgentDaemonSetName(name)}, &ds); err != nil {
		t.Errorf("the fleet's DaemonSet was not created: %v", err)
	}
}

func mustParsePolicyEnvtest(t *testing.T) *AgentNetworkPolicy {
	t.Helper()
	policy, err := parseAgentNetworkPolicy([]byte(`{"enabled": true, "operatorNamespace": "podtrace-system",
		"operatorPodLabels": {"app.kubernetes.io/component": "operator"}, "allowAPIServerToInspect": true}`))
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

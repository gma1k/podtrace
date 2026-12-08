//go:build envtest
// +build envtest

package operator

import (
	"context"
	"strings"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func TestEnvtestRegisterReconcilersWatchesAgentPolicies(t *testing.T) {
	opts := DefaultOptions()
	opts.AgentNetworkPolicy = &AgentNetworkPolicy{Enabled: true, OperatorNamespace: "podtrace-system", OperatorPodLabels: map[string]string{"a": "b"}}
	if err := registerReconcilers(connectedManager(t), opts); err != nil {
		t.Fatalf("registerReconcilers: %v", err)
	}
}

func TestEnvtestAFleetElsewhereGetsAStablePolicyFromTheAPIServer(t *testing.T) {
	scheme, c, ns := setupSharedEnvtest(t)
	ctx := context.Background()
	name := strings.ReplaceAll(ns, "-ns", "")
	if len(name) > podtracev1alpha1.MaxTracerConfigNameLength {
		name = name[:podtracev1alpha1.MaxTracerConfigNameLength]
	}
	name = strings.TrimRight(name, "-")
	tc := &podtracev1alpha1.TracerConfig{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       podtracev1alpha1.TracerConfigSpec{Image: "ghcr.io/gma1k/podtrace:test", SystemNamespace: ns},
	}
	if err := c.Create(ctx, tc); err != nil {
		t.Fatalf("create TracerConfig: %v", err)
	}
	t.Cleanup(func() { _ = c.Delete(context.Background(), tc) })

	policy, err := parseAgentNetworkPolicy([]byte(`{"enabled": true, "cilium": true, "operatorNamespace": "podtrace-system",
		"operatorPodLabels": {"app.kubernetes.io/component": "operator"}, "metricsFrom": [],
		"inspectFrom": [{"ipBlock": {"cidr": "10.0.0.0/24"}}], "allowAPIServerToInspect": true}`))
	if err != nil {
		t.Fatal(err)
	}
	r := &TracerConfigReconciler{Client: c, APIReader: c, Scheme: scheme, SystemNamespace: "podtrace-system", NetworkPolicy: policy}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}

	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatalf("reconcile without Cilium installed: %v", err)
	}
	var np networkingv1.NetworkPolicy
	key := client.ObjectKey{Namespace: ns, Name: AgentDaemonSetName(name)}
	if err := c.Get(ctx, key, &np); err != nil {
		t.Fatalf("agent NetworkPolicy: %v", err)
	}
	if len(np.Spec.Ingress) != 4 {
		t.Errorf("%d ingress rules, want 4", len(np.Spec.Ingress))
	}

	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	var again networkingv1.NetworkPolicy
	if err := c.Get(ctx, key, &again); err != nil {
		t.Fatal(err)
	}
	if again.ResourceVersion != np.ResourceVersion {
		t.Errorf("the API server's copy differs from the desired policy, so every pass rewrites it: %s -> %s",
			np.ResourceVersion, again.ResourceVersion)
	}
}

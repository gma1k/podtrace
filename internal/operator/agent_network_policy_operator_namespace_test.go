package operator

import (
	"context"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

func TestPlaceOperatorKeepsTheChartValuesWhenTheyNameTheOperatorNamespace(t *testing.T) {
	for _, podNamespace := range []string{"", "podtrace-system"} {
		p := mustParsePolicy(t, chartPolicyJSON)
		p.placeOperator(podNamespace)
		if p.OperatorNamespace != "podtrace-system" || !p.coveredByChart("podtrace-system") {
			t.Errorf("POD_NAMESPACE=%q: operatorNamespace=%q covered=%v, want the chart's namespace and its policies",
				podNamespace, p.OperatorNamespace, p.coveredByChart("podtrace-system"))
		}
	}
}

func TestPlaceOperatorUsesTheNamespaceTheOperatorRunsIn(t *testing.T) {
	p := mustParsePolicy(t, chartPolicyJSON)
	p.placeOperator("openshift-operators")

	peer := p.operatorPeer()
	if got := peer.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"]; got != "openshift-operators" {
		t.Errorf("operator peer namespace = %q, want openshift-operators", got)
	}
	for _, ns := range []string{"podtrace-system", "openshift-operators"} {
		if p.coveredByChart(ns) {
			t.Errorf("a fleet in %s counts as covered by chart policies an OLM install does not have", ns)
		}
	}
}

func TestAFleetInTheBakedNamespaceGetsAPolicyUnderOLM(t *testing.T) {
	p := mustParsePolicy(t, chartPolicyJSON)
	p.placeOperator("openshift-operators")
	r, c := policyReconciler(t, p, fleetIn("podtrace-system"))
	reconcileFleet(t, r)

	policies := agentPolicies(t, c)
	if len(policies) != 1 || policies[0].Namespace != "podtrace-system" {
		t.Fatalf("policies = %+v, want one in podtrace-system", policies)
	}
	for _, rule := range policies[0].Spec.Ingress {
		for _, peer := range rule.From {
			if peer.NamespaceSelector != nil && peer.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] == "podtrace-system" {
				t.Errorf("a rule admits operator pods from podtrace-system, where the OLM operator does not run: %+v", peer)
			}
		}
	}
}

func TestAgentNetworkPolicyFromEnvReadsTheOperatorNamespace(t *testing.T) {
	t.Setenv(AgentNetworkPolicyEnv, chartPolicyJSON)
	t.Setenv("POD_NAMESPACE", "openshift-operators")
	p, err := AgentNetworkPolicyFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if p.OperatorNamespace != "openshift-operators" || !p.renderedElsewhere {
		t.Errorf("policy = %+v, want the operator's own namespace", p)
	}

	got, err := withAgentNetworkPolicy(DefaultOptions())
	if err != nil || got.AgentNetworkPolicy == nil || got.AgentNetworkPolicy.OperatorNamespace != "openshift-operators" {
		t.Errorf("withAgentNetworkPolicy = %+v, %v", got.AgentNetworkPolicy, err)
	}
}

func TestAHelmReleasedAgentPolicyIsNeverTakenOverOrDeleted(t *testing.T) {
	chartPolicy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: AgentDaemonSetName("fleet-b"), Namespace: "podtrace-system",
			Labels:      map[string]string{"app.kubernetes.io/managed-by": "Helm"},
			Annotations: map[string]string{helmReleaseNameAnnotation: "podtrace"},
		},
		Spec: networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"chart": "rendered"}}},
	}
	elsewhere := mustParsePolicy(t, chartPolicyJSON)
	elsewhere.placeOperator("openshift-operators")
	r, c := policyReconciler(t, elsewhere, fleetIn("podtrace-system"), chartPolicy)
	reconcileFleet(t, r)

	var got networkingv1.NetworkPolicy
	key := types.NamespacedName{Namespace: "podtrace-system", Name: AgentDaemonSetName("fleet-b")}
	if err := c.Get(context.Background(), key, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.OwnerReferences) != 0 || got.Labels[LabelManagedBy] != "" || got.Spec.PodSelector.MatchLabels["chart"] != "rendered" {
		t.Fatalf("the operator took over the Helm release's policy: %+v", got.ObjectMeta)
	}

	r.NetworkPolicy = mustParsePolicy(t, chartPolicyJSON)
	reconcileFleet(t, r)
	if err := c.Get(context.Background(), key, &got); err != nil {
		t.Fatalf("the Helm release's policy is gone once the chart covers the fleet again: %v", err)
	}
}

func TestAHelmReleasedCiliumPolicyIsNeverTakenOverOrDeleted(t *testing.T) {
	chartPolicy := &unstructured.Unstructured{}
	chartPolicy.SetGroupVersionKind(ciliumNetworkPolicyGVK)
	chartPolicy.SetNamespace("podtrace-system")
	chartPolicy.SetName(agentAPIServerInspectPolicyName("fleet-b"))
	chartPolicy.SetAnnotations(map[string]string{helmReleaseNameAnnotation: "podtrace"})
	chartPolicy.Object["spec"] = map[string]any{"description": "rendered by the chart"}

	elsewhere := mustParsePolicy(t, chartPolicyJSON)
	elsewhere.placeOperator("openshift-operators")
	r, c := policyReconciler(t, elsewhere, fleetIn("podtrace-system"), chartPolicy)
	reconcileFleet(t, r)

	got := &unstructured.Unstructured{}
	got.SetGroupVersionKind(ciliumNetworkPolicyGVK)
	key := types.NamespacedName{Namespace: "podtrace-system", Name: agentAPIServerInspectPolicyName("fleet-b")}
	if err := c.Get(context.Background(), key, got); err != nil {
		t.Fatal(err)
	}
	if len(got.GetOwnerReferences()) != 0 || got.GetLabels()[LabelManagedBy] != "" {
		t.Fatalf("the operator took over the Helm release's CiliumNetworkPolicy: %+v", got.Object["metadata"])
	}

	r.NetworkPolicy = mustParsePolicy(t, chartPolicyJSON)
	reconcileFleet(t, r)
	if err := c.Get(context.Background(), key, got); err != nil {
		t.Fatalf("the Helm release's CiliumNetworkPolicy is gone once the chart covers the fleet again: %v", err)
	}
}

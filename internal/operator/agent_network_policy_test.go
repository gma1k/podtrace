package operator

import (
	"context"
	"slices"
	"strings"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

const chartPolicyJSON = `{
  "enabled": true,
  "cilium": true,
  "operatorNamespace": "podtrace-system",
  "operatorPodLabels": {"app.kubernetes.io/name": "podtrace", "app.kubernetes.io/instance": "podtrace", "app.kubernetes.io/component": "operator"},
  "metricsFrom": [],
  "inspectFrom": [{"ipBlock": {"cidr": "10.0.0.0/24"}}],
  "allowAPIServerToInspect": true,
  "allowAPIServerProxy": false,
  "allowRemoteNodes": false
}`

func mustParsePolicy(t *testing.T, raw string) *AgentNetworkPolicy {
	t.Helper()
	p, err := parseAgentNetworkPolicy([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func fleetIn(namespace string) *podtracev1alpha1.TracerConfig {
	return &podtracev1alpha1.TracerConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "fleet-b", UID: "fleet-b-uid"},
		Spec:       podtracev1alpha1.TracerConfigSpec{Image: "ghcr.io/gma1k/podtrace:test", SystemNamespace: namespace},
	}
}

func policyTestMapper(t *testing.T) meta.RESTMapper {
	t.Helper()
	m := meta.NewDefaultRESTMapper(nil)
	for gvk := range newOperatorScheme(t).AllKnownTypes() {
		m.Add(gvk, meta.RESTScopeNamespace)
	}
	m.Add(podtracev1alpha1.GroupVersion.WithKind("TracerConfig"), meta.RESTScopeRoot)
	m.Add(ciliumNetworkPolicyGVK, meta.RESTScopeNamespace)
	return m
}

func policyReconciler(t *testing.T, policy *AgentNetworkPolicy, objects ...client.Object) (*TracerConfigReconciler, client.Client) {
	t.Helper()
	scheme := newOperatorScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).WithRESTMapper(policyTestMapper(t)).
		WithStatusSubresource(&podtracev1alpha1.TracerConfig{}).
		WithObjects(objects...).Build()
	return &TracerConfigReconciler{Client: c, Scheme: scheme, SystemNamespace: "podtrace-system", NetworkPolicy: policy}, c
}

func reconcileFleet(t *testing.T, r *TracerConfigReconciler) {
	t.Helper()
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "fleet-b"}}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
}

func agentPolicies(t *testing.T, c client.Client) []networkingv1.NetworkPolicy {
	t.Helper()
	var list networkingv1.NetworkPolicyList
	if err := c.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	return list.Items
}

func ciliumPolicies(t *testing.T, c client.Client) []unstructured.Unstructured {
	t.Helper()
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicyList"})
	if err := c.List(context.Background(), list); err != nil {
		t.Fatal(err)
	}
	return list.Items
}

func TestParseAgentNetworkPolicy(t *testing.T) {
	p := mustParsePolicy(t, chartPolicyJSON)
	if p.MetricsFrom != nil {
		t.Error("an empty metricsFrom must decode to nil so the stored policy compares equal on the next pass")
	}
	if len(p.InspectFrom) != 1 || p.InspectFrom[0].IPBlock == nil {
		t.Errorf("inspectFrom = %+v", p.InspectFrom)
	}
	if got := mustParsePolicy(t, `{"enabled": false, "cilium": false}`); got.Enabled {
		t.Error("enabled false decoded as true")
	}

	for name, raw := range map[string]string{
		"unknown field":     `{"enabled": true, "operatorNamespace": "ns", "operatorPodLabels": {"a": "b"}, "typo": 1}`,
		"no operator label": `{"enabled": true, "operatorNamespace": "ns"}`,
		"bad namespace":     `{"enabled": true, "operatorNamespace": "Not_A_Namespace", "operatorPodLabels": {"a": "b"}}`,
		"trailing data":     `{"enabled": false} {}`,
		"not json":          `enabled`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseAgentNetworkPolicy([]byte(raw)); err == nil {
				t.Errorf("accepted %s", raw)
			}
		})
	}
}

func TestAgentNetworkPolicyFromEnv(t *testing.T) {
	t.Setenv(AgentNetworkPolicyEnv, "")
	if p, err := AgentNetworkPolicyFromEnv(); err != nil || p != nil {
		t.Errorf("unset env = %+v, %v; want nil, nil", p, err)
	}
	t.Setenv(AgentNetworkPolicyEnv, chartPolicyJSON)
	if p, err := AgentNetworkPolicyFromEnv(); err != nil || p == nil || !p.Enabled {
		t.Errorf("chart env = %+v, %v", p, err)
	}
	t.Setenv(AgentNetworkPolicyEnv, "{")
	if _, err := AgentNetworkPolicyFromEnv(); err == nil || !strings.Contains(err.Error(), AgentNetworkPolicyEnv) {
		t.Errorf("malformed env error = %v, want one naming %s", err, AgentNetworkPolicyEnv)
	}
}

func TestAFleetOutsideTheOperatorNamespaceGetsTheChartPolicy(t *testing.T) {
	r, c := policyReconciler(t, mustParsePolicy(t, chartPolicyJSON), fleetIn("fleet-b"))
	reconcileFleet(t, r)

	policies := agentPolicies(t, c)
	if len(policies) != 1 {
		t.Fatalf("%d NetworkPolicies, want 1", len(policies))
	}
	np := policies[0]
	if np.Namespace != "fleet-b" || np.Name != AgentDaemonSetName("fleet-b") {
		t.Errorf("policy %s/%s, want fleet-b/%s", np.Namespace, np.Name, AgentDaemonSetName("fleet-b"))
	}
	if np.Spec.PodSelector.MatchLabels[LabelTracerConfig] != "fleet-b" {
		t.Errorf("pod selector %v does not select this fleet", np.Spec.PodSelector.MatchLabels)
	}
	if len(np.OwnerReferences) != 1 || np.OwnerReferences[0].Name != "fleet-b" {
		t.Errorf("owner references %+v, want the TracerConfig", np.OwnerReferences)
	}

	var inspect []networkingv1.NetworkPolicyPeer
	inspectRules := 0
	for _, rule := range np.Spec.Ingress {
		if rule.Ports[0].Port.String() == agentInspectPortName {
			inspectRules++
			inspect = rule.From
		}
	}
	if inspectRules != 1 || len(inspect) != 2 {
		t.Fatalf("inspect rules = %d with peers %+v; want one rule for the operator and inspectFrom", inspectRules, inspect)
	}
	operator := inspect[0]
	if operator.NamespaceSelector == nil || operator.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "podtrace-system" {
		t.Errorf("operator peer %+v must name the operator's namespace; without it the peer selects pods in fleet-b", operator)
	}
	if operator.PodSelector == nil || operator.PodSelector.MatchLabels["app.kubernetes.io/component"] != "operator" {
		t.Errorf("operator peer %+v must select the operator pod", operator)
	}
	if inspect[1].IPBlock == nil || inspect[1].IPBlock.CIDR != "10.0.0.0/24" {
		t.Errorf("inspectFrom peer lost: %+v", inspect[1])
	}

	cnps := ciliumPolicies(t, c)
	if len(cnps) != 1 || cnps[0].GetName() != agentAPIServerInspectPolicyName("fleet-b") || cnps[0].GetNamespace() != "fleet-b" {
		t.Fatalf("CiliumNetworkPolicies = %d, want only the inspect one in fleet-b", len(cnps))
	}
	entities, _, _ := unstructured.NestedSlice(cnps[0].Object, "spec", "ingress")
	from := entities[0].(map[string]any)["fromEntities"].([]any)
	if !slices.Equal(from, []any{"kube-apiserver"}) {
		t.Errorf("fromEntities = %v; remote-node must stay out when allowRemoteNodes is off", from)
	}
}

func TestRemoteNodesAreAdmittedWhenAllowed(t *testing.T) {
	p := mustParsePolicy(t, chartPolicyJSON)
	p.AllowRemoteNodes = true
	p.AllowAPIServerProxy = true
	r, c := policyReconciler(t, p, fleetIn("fleet-b"))
	reconcileFleet(t, r)

	cnps := ciliumPolicies(t, c)
	if len(cnps) != 2 {
		t.Fatalf("%d CiliumNetworkPolicies, want inspect and proxy", len(cnps))
	}
	for _, cnp := range cnps {
		ingress, _, _ := unstructured.NestedSlice(cnp.Object, "spec", "ingress")
		from := ingress[0].(map[string]any)["fromEntities"].([]any)
		if !slices.Equal(from, []any{"kube-apiserver", "remote-node"}) {
			t.Errorf("%s fromEntities = %v", cnp.GetName(), from)
		}
	}
}

func TestAFleetInTheOperatorNamespaceIsLeftToTheChart(t *testing.T) {
	r, c := policyReconciler(t, mustParsePolicy(t, chartPolicyJSON), fleetIn("podtrace-system"))
	reconcileFleet(t, r)
	if got := agentPolicies(t, c); len(got) != 0 {
		t.Errorf("%d NetworkPolicies; the chart already covers its own namespace", len(got))
	}
	if got := ciliumPolicies(t, c); len(got) != 0 {
		t.Errorf("%d CiliumNetworkPolicies; the chart already covers its own namespace", len(got))
	}
}

func staleFleetPolicies(namespace string) []client.Object {
	np := &networkingv1.NetworkPolicy{
		ObjectMeta: ManagedObjectMeta(AgentDaemonSetName("fleet-b"), namespace, ComponentAgent, agentObjectLabels("fleet-b")),
	}
	cnp := &unstructured.Unstructured{}
	cnp.SetGroupVersionKind(ciliumNetworkPolicyGVK)
	cnp.SetNamespace(namespace)
	cnp.SetName(agentAPIServerInspectPolicyName("fleet-b"))
	cnp.SetLabels(ManagedObjectMeta("", "", ComponentAgent, agentObjectLabels("fleet-b")).Labels)
	return []client.Object{np, cnp}
}

func TestPoliciesFollowTheFleetToItsNewNamespace(t *testing.T) {
	objects := append([]client.Object{fleetIn("fleet-new")}, staleFleetPolicies("fleet-old")...)
	r, c := policyReconciler(t, mustParsePolicy(t, chartPolicyJSON), objects...)
	reconcileFleet(t, r)

	for _, np := range agentPolicies(t, c) {
		if np.Namespace != "fleet-new" {
			t.Errorf("NetworkPolicy left behind in %s", np.Namespace)
		}
	}
	for _, cnp := range ciliumPolicies(t, c) {
		if cnp.GetNamespace() != "fleet-new" {
			t.Errorf("CiliumNetworkPolicy left behind in %s", cnp.GetNamespace())
		}
	}
	if len(agentPolicies(t, c)) != 1 || len(ciliumPolicies(t, c)) != 1 {
		t.Error("the fleet's new namespace lacks its policies")
	}
}

func TestTurningThePolicyOffRemovesWhatTheOperatorMade(t *testing.T) {
	objects := append([]client.Object{fleetIn("fleet-b")}, staleFleetPolicies("fleet-b")...)
	r, c := policyReconciler(t, mustParsePolicy(t, `{"enabled": false, "cilium": true}`), objects...)
	reconcileFleet(t, r)
	if got := agentPolicies(t, c); len(got) != 0 {
		t.Errorf("%d NetworkPolicies survive networkPolicy.enabled=false", len(got))
	}
	if got := ciliumPolicies(t, c); len(got) != 0 {
		t.Errorf("%d CiliumNetworkPolicies survive networkPolicy.enabled=false", len(got))
	}
}

func TestWithoutChartValuesTheOperatorLeavesPoliciesAlone(t *testing.T) {
	objects := append([]client.Object{fleetIn("fleet-b")}, staleFleetPolicies("fleet-b")...)
	r, c := policyReconciler(t, nil, objects...)
	reconcileFleet(t, r)
	if got := agentPolicies(t, c); len(got) != 1 {
		t.Errorf("%d NetworkPolicies; an operator without the chart's values must not touch them", len(got))
	}
}

func TestAPolicyThatMatchesIsNotRewritten(t *testing.T) {
	r, c := policyReconciler(t, mustParsePolicy(t, chartPolicyJSON), fleetIn("fleet-b"))
	reconcileFleet(t, r)
	before := agentPolicies(t, c)[0].ResourceVersion
	cnpBefore := ciliumPolicies(t, c)[0].GetResourceVersion()
	reconcileFleet(t, r)
	if after := agentPolicies(t, c)[0].ResourceVersion; after != before {
		t.Errorf("NetworkPolicy rewritten on an unchanged pass: %s -> %s", before, after)
	}
	if after := ciliumPolicies(t, c)[0].GetResourceVersion(); after != cnpBefore {
		t.Errorf("CiliumNetworkPolicy rewritten on an unchanged pass: %s -> %s", cnpBefore, after)
	}
}

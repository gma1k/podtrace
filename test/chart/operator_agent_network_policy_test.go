package chart_test

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/gma1k/podtrace/internal/operator"
)

const policyPeersValues = `networkPolicy:
  enabled: true
  metricsFrom:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: monitoring
  inspectFrom:
    - ipBlock:
        cidr: 10.0.0.0/24
`

func operatorPolicyFromRender(t *testing.T, out []byte) *operator.AgentNetworkPolicy {
	t.Helper()
	var deploy appsv1.Deployment
	mustFindObject(t, out, "Deployment", "podtrace-operator").decode(t, &deploy)
	for _, env := range deploy.Spec.Template.Spec.Containers[0].Env {
		if env.Name != operator.AgentNetworkPolicyEnv {
			continue
		}
		t.Setenv(operator.AgentNetworkPolicyEnv, env.Value)
		p, err := operator.AgentNetworkPolicyFromEnv()
		if err != nil {
			t.Fatalf("the operator rejects the chart's %s: %v", operator.AgentNetworkPolicyEnv, err)
		}
		if p == nil {
			t.Fatalf("%s is empty", operator.AgentNetworkPolicyEnv)
		}
		return p
	}
	t.Fatalf("the operator Deployment has no %s", operator.AgentNetworkPolicyEnv)
	return nil
}

func TestTheOperatorPolicyForOtherNamespacesMatchesTheChartPolicy(t *testing.T) {
	values := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(values, []byte(policyPeersValues), 0o600); err != nil {
		t.Fatal(err)
	}
	out := renderChartArgs(t, "-f", values)

	var chartPolicy networkingv1.NetworkPolicy
	mustFindObject(t, out, "NetworkPolicy", "podtrace-agent").decode(t, &chartPolicy)
	p := operatorPolicyFromRender(t, out)
	if !p.Enabled {
		t.Fatal("networkPolicy.enabled=true reached the operator as disabled")
	}
	got := p.AgentNetworkPolicySpec("default")

	for k, v := range chartPolicy.Spec.PodSelector.MatchLabels {
		if got.PodSelector.MatchLabels[k] != v {
			t.Errorf("operator pod selector %v lacks the chart's %s=%s", got.PodSelector.MatchLabels, k, v)
		}
	}
	if !reflect.DeepEqual(got.PolicyTypes, chartPolicy.Spec.PolicyTypes) {
		t.Errorf("policy types %v, chart %v", got.PolicyTypes, chartPolicy.Spec.PolicyTypes)
	}
	if len(got.Ingress) != len(chartPolicy.Spec.Ingress) {
		t.Fatalf("operator renders %d ingress rules, chart %d", len(got.Ingress), len(chartPolicy.Spec.Ingress))
	}
	for i, want := range chartPolicy.Spec.Ingress {
		rule := got.Ingress[i]
		if !reflect.DeepEqual(rule.Ports, want.Ports) {
			t.Errorf("rule %d ports %+v, chart %+v", i, rule.Ports, want.Ports)
		}
		if len(rule.From) != len(want.From) {
			t.Errorf("rule %d has %d peers, chart %d", i, len(rule.From), len(want.From))
			continue
		}
		for j, peer := range want.From {
			op := rule.From[j]
			if peer.PodSelector != nil && peer.NamespaceSelector == nil {
				if op.NamespaceSelector == nil || op.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "podtrace-system" {
					t.Errorf("rule %d peer %d: the operator peer must name the operator namespace, got %+v", i, j, op.NamespaceSelector)
				}
				if op.PodSelector == nil || !reflect.DeepEqual(op.PodSelector.MatchLabels, peer.PodSelector.MatchLabels) {
					t.Errorf("rule %d peer %d selects %+v, chart %+v", i, j, op.PodSelector, peer.PodSelector)
				}
				continue
			}
			if !reflect.DeepEqual(op, peer) {
				t.Errorf("rule %d peer %d is %+v, chart %+v", i, j, op, peer)
			}
		}
	}
}

func TestTheOperatorLearnsThePolicyDefaultsAndWhetherCiliumIsThere(t *testing.T) {
	off := operatorPolicyFromRender(t, renderChart(t))
	if off.Enabled || off.Cilium {
		t.Errorf("default render = enabled %v cilium %v, want both false", off.Enabled, off.Cilium)
	}
	if !off.AllowRemoteNodes {
		t.Error("default render drops allowRemoteNodes")
	}
	on := operatorPolicyFromRender(t, renderChartWithAPIVersions(t, []string{"cilium.io/v2"}, "networkPolicy.allowRemoteNodes=false"))
	if !on.Cilium || on.AllowRemoteNodes {
		t.Errorf("cilium render = cilium %v allowRemoteNodes %v, want true and false", on.Cilium, on.AllowRemoteNodes)
	}
}

func TestTheOperatorMayManageAgentPolicies(t *testing.T) {
	for name, apis := range map[string][]string{"plain": nil, "cilium": {"cilium.io/v2"}} {
		t.Run(name, func(t *testing.T) {
			var role rbacv1.ClusterRole
			mustFindObject(t, renderChartWithAPIVersions(t, apis), "ClusterRole", "podtrace-operator").decode(t, &role)
			var networkPolicies, ciliumPolicies bool
			for _, rule := range role.Rules {
				for _, res := range rule.Resources {
					switch {
					case res == "networkpolicies" && contains(rule.APIGroups, "networking.k8s.io") && contains(rule.Verbs, "delete"):
						networkPolicies = true
					case res == "ciliumnetworkpolicies" && contains(rule.APIGroups, "cilium.io") && contains(rule.Verbs, "delete"):
						ciliumPolicies = true
					}
				}
			}
			if !networkPolicies {
				t.Error("the operator cannot manage or remove agent NetworkPolicies")
			}
			if ciliumPolicies != (apis != nil) {
				t.Errorf("ciliumnetworkpolicies granted = %v, want %v", ciliumPolicies, apis != nil)
			}
		})
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

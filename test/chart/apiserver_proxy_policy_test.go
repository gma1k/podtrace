package chart_test

import (
	"strings"
	"testing"
)

func TestTheAPIServerProxyPolicyIsRenderedOnlyWhenAskedForOnCilium(t *testing.T) {
	cilium := []string{"cilium.io/v2"}
	for name, tt := range map[string]struct {
		apis []string
		set  []string
		want bool
	}{
		"off by default":           {cilium, []string{"networkPolicy.enabled=true"}, false},
		"no Cilium":                {nil, []string{"networkPolicy.enabled=true", "networkPolicy.allowAPIServerProxy=true"}, false},
		"no network policy at all": {cilium, []string{"networkPolicy.allowAPIServerProxy=true"}, false},
		"asked for, on Cilium":     {cilium, []string{"networkPolicy.enabled=true", "networkPolicy.allowAPIServerProxy=true"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			out := string(renderChartWithAPIVersions(t, tt.apis, tt.set...))
			if got := strings.Contains(out, "name: podtrace-agent-apiserver-proxy"); got != tt.want {
				t.Errorf("CiliumNetworkPolicy rendered = %v, want %v", got, tt.want)
			}
			if tt.want {
				for _, needed := range []string{"- kube-apiserver", `port: "9090"`, "podtrace.io/component: agent"} {
					if !strings.Contains(out, needed) {
						t.Errorf("the policy lacks %q", needed)
					}
				}
				if !strings.Contains(out, "- remote-node") {
					t.Error("the default drops remote-node, so status loses agents on other nodes")
				}
			}
		})
	}
}

func TestTheAPIServerReachesTheInspectPortOnCiliumOnceThePolicyIsOn(t *testing.T) {
	cilium := []string{"cilium.io/v2"}
	for name, tt := range map[string]struct {
		apis []string
		set  []string
		want bool
	}{
		"policy on, Cilium":   {cilium, []string{"networkPolicy.enabled=true"}, true},
		"turned off":          {cilium, []string{"networkPolicy.enabled=true", "networkPolicy.allowAPIServerToInspect=false"}, false},
		"no Cilium":           {nil, []string{"networkPolicy.enabled=true"}, false},
		"no network policies": {cilium, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			out := renderChartWithAPIVersions(t, tt.apis, tt.set...)
			o, ok := findObject(t, out, "CiliumNetworkPolicy", "podtrace-agent-apiserver-inspect")
			if ok != tt.want {
				t.Fatalf("inspect policy rendered = %v, want %v", ok, tt.want)
			}
			if !ok {
				return
			}
			body := string(o.raw)
			if !strings.Contains(body, "- remote-node") {
				t.Error("the default drops remote-node, so status loses agents on other nodes")
			}
			for _, needed := range []string{"- kube-apiserver", `port: "9092"`, "podtrace.io/component: agent"} {
				if !strings.Contains(body, needed) {
					t.Errorf("the policy lacks %q", needed)
				}
			}
			if strings.Contains(body, `port: "9090"`) {
				t.Error("the inspect policy widens the metrics port too")
			}
		})
	}
}

func TestRemoteNodesStayInEveryAPIServerPolicyUntilTurnedOff(t *testing.T) {
	cilium := []string{"cilium.io/v2"}
	policies := []string{"podtrace-agent-apiserver-inspect", "podtrace-agent-apiserver-proxy", "podtrace-operator-apiserver-proxy"}
	for _, allow := range []bool{true, false} {
		set := []string{"networkPolicy.enabled=true", "networkPolicy.allowAPIServerProxy=true"}
		if !allow {
			set = append(set, "networkPolicy.allowRemoteNodes=false")
		}
		out := renderChartWithAPIVersions(t, cilium, set...)
		for _, name := range policies {
			o := mustFindObject(t, out, "CiliumNetworkPolicy", name)
			if got := strings.Contains(string(o.raw), "- remote-node"); got != allow {
				t.Errorf("allowRemoteNodes=%v: %s admits remote-node = %v", allow, name, got)
			}
		}
	}
}

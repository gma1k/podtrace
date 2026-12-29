package chart_test

import (
	"bytes"
	"reflect"
	"testing"
)

type podMonitor struct {
	Spec struct {
		NamespaceSelector struct {
			MatchNames []string `json:"matchNames"`
		} `json:"namespaceSelector"`
	} `json:"spec"`
}

func TestThePodMonitorSelectsTheSystemNamespaceAndTheListedFleets(t *testing.T) {
	for name, tc := range map[string]struct {
		flags []string
		want  []string
	}{
		"default":        {nil, []string{"podtrace-system"}},
		"renamed":        {[]string{"namespace.name=foo"}, []string{"foo"}},
		"other fleets":   {[]string{"metrics.podMonitor.extraNamespaces={team-a,team-b}"}, []string{"podtrace-system", "team-a", "team-b"}},
		"no repetitions": {[]string{"metrics.podMonitor.extraNamespaces={podtrace-system,team-a}"}, []string{"podtrace-system", "team-a"}},
	} {
		t.Run(name, func(t *testing.T) {
			var monitor podMonitor
			out := renderChartWithAPIVersions(t, []string{"monitoring.coreos.com/v1"}, tc.flags...)
			mustFindObject(t, out, "PodMonitor", "podtrace-agent").decode(t, &monitor)
			if got := monitor.Spec.NamespaceSelector.MatchNames; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("PodMonitor selects %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTheMetricsPlaneSkipsTheSystemNamespaceUnlessToldOtherwise(t *testing.T) {
	for name, tc := range map[string]struct {
		flags []string
		want  []string
	}{
		"default":  {nil, []string{"podtrace-system"}},
		"renamed":  {[]string{"namespace.name=foo"}, []string{"foo"}},
		"own list": {[]string{"namespace.name=foo", "agent.metrics.excludeNamespaces={kube-system}"}, []string{"kube-system"}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := renderedTracerConfig(t, tc.flags...).Spec.Agent.Metrics.ExcludeNamespaces; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("excludeNamespaces = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAnEmptyExclusionListSkipsNoNamespace(t *testing.T) {
	out := renderChartArgs(t, "--set-json", "agent.metrics.excludeNamespaces=[]", "--set", "crds.install=false")
	if !bytes.Contains(out, []byte("kernelAggregation: true")) {
		t.Fatal("the render has no metrics plane settings")
	}
	if bytes.Contains(out, []byte("excludeNamespaces")) {
		t.Error("an explicit empty list still excludes a namespace")
	}
}

func TestTheSchemaRefusesAnInvalidFleetNamespace(t *testing.T) {
	if _, err := helmTemplate(t, "--set", "metrics.podMonitor.extraNamespaces={Team_A}"); err == nil {
		t.Error("the schema accepts a PodMonitor namespace that is not a DNS label")
	}
}

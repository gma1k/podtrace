package chart_test

import (
	"testing"
)

func TestEveryCRDCarriesTheNameLabelTheUninstallDocsSelect(t *testing.T) {
	out := renderChart(t)
	crds := 0
	for _, o := range renderedObjects(t, out) {
		if o.Kind != "CustomResourceDefinition" {
			continue
		}
		crds++
		var c struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
		}
		o.decode(t, &c)
		if got := c.Metadata.Labels["app.kubernetes.io/name"]; got != "podtrace" {
			t.Errorf("CRD %s has app.kubernetes.io/name=%q; `kubectl delete crd -l app.kubernetes.io/name=podtrace` would miss it", o.Metadata.Name, got)
		}
	}
	if crds != 6 {
		t.Errorf("rendered %d CRDs, want 6", crds)
	}
}

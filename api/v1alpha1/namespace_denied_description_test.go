package v1alpha1

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestNamespacesNamedByCollectsOnlyNamesTheAuthorWrote(t *testing.T) {
	sel := &metav1.LabelSelector{
		MatchLabels: map[string]string{corev1.LabelMetadataName: "payments", "tier": "prod"},
		MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: corev1.LabelMetadataName, Operator: metav1.LabelSelectorOpIn, Values: []string{"billing", ""}},
			{Key: corev1.LabelMetadataName, Operator: metav1.LabelSelectorOpNotIn, Values: []string{"secret-customer"}},
			{Key: "team", Operator: metav1.LabelSelectorOpIn, Values: []string{"not-a-namespace"}},
		},
	}
	got := NamespacesNamedBy(sel, "ref-ns", "")
	want := map[string]struct{}{"payments": {}, "billing": {}, "ref-ns": {}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("NamespacesNamedBy = %v, want %v", got, want)
	}
}

func TestNamespacesNamedByWithoutSelectorKeepsExtra(t *testing.T) {
	got := NamespacesNamedBy(nil, "ref-ns")
	if _, ok := got["ref-ns"]; !ok || len(got) != 1 {
		t.Errorf("NamespacesNamedBy(nil) = %v", got)
	}
	if got := NamespacesNamedBy(&metav1.LabelSelector{MatchLabels: map[string]string{corev1.LabelMetadataName: ""}}); len(got) != 0 {
		t.Errorf("an empty name was collected: %v", got)
	}
}

func TestDescribeDeniedNamespaces(t *testing.T) {
	named := map[string]struct{}{"payments": {}, "billing": {}}
	cases := []struct {
		name   string
		denied []string
		want   string
	}{
		{"AllNamed", []string{"billing", "payments"}, "namespace(s) [billing payments]"},
		{"NoneNamed", []string{"customer-acme", "customer-zeta"}, "2 namespace(s)"},
		{"Mixed", []string{"billing", "customer-acme", "customer-zeta"}, "namespace(s) [billing] and 2 other namespace(s)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DescribeDeniedNamespaces(tc.denied, named); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDescribeDeniedNamespacesNamesAtMostTheBound(t *testing.T) {
	named := map[string]struct{}{}
	denied := make([]string, 0, 3*MaxDeniedNamespacesNamed)
	for i := range 3 * MaxDeniedNamespacesNamed {
		ns := fmt.Sprintf("ns-%03d", i)
		named[ns] = struct{}{}
		denied = append(denied, ns)
	}
	got := DescribeDeniedNamespaces(denied, named)
	if strings.Count(got, "ns-") != MaxDeniedNamespacesNamed {
		t.Errorf("named %d namespaces, want %d: %q", strings.Count(got, "ns-"), MaxDeniedNamespacesNamed, got)
	}
	if !strings.HasSuffix(got, fmt.Sprintf("and %d other namespace(s)", 2*MaxDeniedNamespacesNamed)) {
		t.Errorf("overflow not counted: %q", got)
	}
}

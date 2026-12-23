package v1alpha1

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestSelectorHasTerms(t *testing.T) {
	cases := []struct {
		name string
		sel  *metav1.LabelSelector
		want bool
	}{
		{"nil", nil, false},
		{"empty", &metav1.LabelSelector{}, false},
		{"empty lists", &metav1.LabelSelector{MatchLabels: map[string]string{}, MatchExpressions: []metav1.LabelSelectorRequirement{}}, false},
		{"match labels", &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}}, true},
		{"match expressions", &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "app", Operator: metav1.LabelSelectorOpExists}}}, true},
	}
	for _, c := range cases {
		if got := SelectorHasTerms(c.sel); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

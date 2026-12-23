package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// SelectorHasTerms reports whether sel narrows the pods it matches. An empty
// selector would match every pod, so podtrace treats it as unset, as the CRD
// schema and the admission webhook do.
func SelectorHasTerms(sel *metav1.LabelSelector) bool {
	return sel != nil && (len(sel.MatchLabels) > 0 || len(sel.MatchExpressions) > 0)
}

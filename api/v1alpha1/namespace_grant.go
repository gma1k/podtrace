package v1alpha1

import (
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// AllowTracingFromAnnotation is the opt-in grant a Namespace must carry
// before podtrace CRs living in OTHER namespaces may trace its pods.
const AllowTracingFromAnnotation = "podtrace.io/allow-tracing-from"

// AllowTracingFromWildcard grants every source namespace.
const AllowTracingFromWildcard = "*"

// NamespaceAllowsTracingFrom reports whether the target Namespace's
// AllowTracingFromAnnotation permits CRs in sourceNamespace to trace
// its pods.
func NamespaceAllowsTracingFrom(target *corev1.Namespace, sourceNamespace string) bool {
	if target == nil || sourceNamespace == "" {
		return false
	}
	if target.Name == sourceNamespace {
		return true
	}
	grant, ok := target.Annotations[AllowTracingFromAnnotation]
	if !ok {
		return false
	}
	for _, entry := range strings.Split(grant, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if entry == AllowTracingFromWildcard || entry == sourceNamespace {
			return true
		}
	}
	return false
}

// MaxDeniedNamespacesNamed bounds how many excluded namespaces one message
// names; the rest are counted.
const MaxDeniedNamespacesNamed = 10

// NamespacesNamedBy returns the namespaces a CR author wrote down by name:
// the values a selector pins through the kubernetes.io/metadata.name label
// (matchLabels or an In expression), plus extra, such as podRef namespaces.
func NamespacesNamedBy(sel *metav1.LabelSelector, extra ...string) map[string]struct{} {
	named := map[string]struct{}{}
	for _, ns := range extra {
		if ns != "" {
			named[ns] = struct{}{}
		}
	}
	if sel == nil {
		return named
	}
	if ns, ok := sel.MatchLabels[corev1.LabelMetadataName]; ok && ns != "" {
		named[ns] = struct{}{}
	}
	for _, req := range sel.MatchExpressions {
		if req.Key != corev1.LabelMetadataName || req.Operator != metav1.LabelSelectorOpIn {
			continue
		}
		for _, ns := range req.Values {
			if ns != "" {
				named[ns] = struct{}{}
			}
		}
	}
	return named
}

// DescribeDeniedNamespaces names the excluded namespaces the author named,
// up to MaxDeniedNamespacesNamed, and counts the others.
func DescribeDeniedNamespaces(denied []string, named map[string]struct{}) string {
	shown := make([]string, 0, min(len(denied), MaxDeniedNamespacesNamed))
	others := 0
	for _, ns := range denied {
		if _, ok := named[ns]; ok && len(shown) < MaxDeniedNamespacesNamed {
			shown = append(shown, ns)
			continue
		}
		others++
	}
	switch {
	case others == 0:
		return fmt.Sprintf("namespace(s) %v", shown)
	case len(shown) == 0:
		return fmt.Sprintf("%d namespace(s)", others)
	default:
		return fmt.Sprintf("namespace(s) %v and %d other namespace(s)", shown, others)
	}
}

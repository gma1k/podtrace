//go:build envtest
// +build envtest

package v1alpha1_test

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func targetObject(kind, name string, spec map[string]any) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "podtrace.io/v1alpha1",
		"kind":       kind,
		"metadata":   map[string]any{"name": name, "namespace": "target-schema"},
		"spec":       spec,
	}}
	return obj
}

func podTraceSpec(extra map[string]any) map[string]any {
	spec := map[string]any{"exporterRef": map[string]any{"name": "otel"}}
	for k, v := range extra {
		spec[k] = v
	}
	return spec
}

func sessionSpec(extra map[string]any) map[string]any {
	spec := map[string]any{"duration": "30s", "reportRef": map[string]any{"configMap": map[string]any{"name": "out"}}}
	for k, v := range extra {
		spec[k] = v
	}
	return spec
}

func TestEnvtest_TargetSchemaRejectsWhatWouldMatchEveryPodOrNothing(t *testing.T) {
	h := setupEnvtest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "target-schema"}}
	if err := h.client.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create namespace: %v", err)
	}

	byLabel := map[string]any{"matchLabels": map[string]any{"app": "api"}}
	byExpression := map[string]any{"matchExpressions": []any{map[string]any{"key": "app", "operator": "Exists"}}}
	cases := []struct {
		name     string
		kind     string
		spec     map[string]any
		rejected string
	}{
		{"session empty selector", "PodTraceSession", sessionSpec(map[string]any{"selector": map[string]any{}}), "an empty selector would match every pod"},
		{"session selector with empty lists", "PodTraceSession", sessionSpec(map[string]any{"selector": map[string]any{"matchLabels": map[string]any{}, "matchExpressions": []any{}}}), "an empty selector would match every pod"},
		{"session empty podRefs", "PodTraceSession", sessionSpec(map[string]any{"podRefs": []any{}}), "spec.podRefs"},
		{"session container name with a slash", "PodTraceSession", sessionSpec(map[string]any{"selector": byLabel, "containerName": "app/../x"}), "spec.containerName"},
		{"session container name too long", "PodTraceSession", sessionSpec(map[string]any{"selector": byLabel, "containerName": strings.Repeat("a", 64)}), "spec.containerName"},
		{"podtrace empty selector", "PodTrace", podTraceSpec(map[string]any{"selector": map[string]any{}}), "an empty selector would match every pod"},
		{"podtrace empty podRefs", "PodTrace", podTraceSpec(map[string]any{"podRefs": []any{}}), "spec.podRefs"},
		{"podtrace container name uppercase", "PodTrace", podTraceSpec(map[string]any{"selector": byLabel, "containerName": "App"}), "spec.containerName"},
		{"session match labels", "PodTraceSession", sessionSpec(map[string]any{"selector": byLabel, "containerName": strings.Repeat("a", 63)}), ""},
		{"session match expressions", "PodTraceSession", sessionSpec(map[string]any{"selector": byExpression, "containerName": "app-1"}), ""},
		{"session pod refs", "PodTraceSession", sessionSpec(map[string]any{"podRefs": []any{map[string]any{"name": "api-0"}}}), ""},
		{"podtrace match labels", "PodTrace", podTraceSpec(map[string]any{"selector": byLabel, "containerName": "sidecar"}), ""},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			obj := targetObject(c.kind, "target-"+strings.ToLower(c.kind)+"-"+string(rune('a'+i)), c.spec)
			err := h.client.Create(ctx, obj)
			if c.rejected == "" {
				if err != nil {
					t.Fatalf("a valid %s was rejected: %v", c.kind, err)
				}
				return
			}
			if !apierrors.IsInvalid(err) || !strings.Contains(err.Error(), c.rejected) {
				t.Fatalf("got %v, want an Invalid error naming %q", err, c.rejected)
			}
		})
	}
}

package v1alpha1_test

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
	webhookv1alpha1 "github.com/gma1k/podtrace/internal/webhook/v1alpha1"
)

func grantNS(name, grant string) *corev1.Namespace {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
	if grant != "" {
		ns.Annotations = map[string]string{podtracev1alpha1.AllowTracingFromAnnotation: grant}
	}
	return ns
}

func TestPodTraceSessionValidator_CrossNamespaceGrant(t *testing.T) {
	cases := []struct {
		name      string
		podRefs   []podtracev1alpha1.PodRef
		nsObjects []client.Object
		wantError string
	}{
		{
			name:    "ungranted-cross-namespace-podref-rejected",
			podRefs: []podtracev1alpha1.PodRef{{Namespace: "team-b", Name: "victim"}},
			nsObjects: []client.Object{
				grantNS("team-b", ""),
			},
			wantError: `namespace "team-b" does not grant tracing to "default"`,
		},
		{
			name:      "missing-target-namespace-rejected-fail-closed",
			podRefs:   []podtracev1alpha1.PodRef{{Namespace: "ghost", Name: "victim"}},
			wantError: `namespace "ghost" does not grant tracing`,
		},
		{
			name:    "granted-cross-namespace-podref-allowed",
			podRefs: []podtracev1alpha1.PodRef{{Namespace: "team-b", Name: "pod"}},
			nsObjects: []client.Object{
				grantNS("team-b", "default"),
			},
			wantError: "",
		},
		{
			name:    "wildcard-grant-allowed",
			podRefs: []podtracev1alpha1.PodRef{{Namespace: "team-b", Name: "pod"}},
			nsObjects: []client.Object{
				grantNS("team-b", "*"),
			},
			wantError: "",
		},
		{
			name:      "own-namespace-podref-allowed",
			podRefs:   []podtracev1alpha1.PodRef{{Namespace: "default", Name: "pod"}},
			wantError: "",
		},
		{
			name:      "implicit-namespace-podref-allowed",
			podRefs:   []podtracev1alpha1.PodRef{{Name: "pod"}},
			wantError: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newClientWithExporter(t, "default", "prod-otlp", tc.nsObjects...)
			v := &webhookv1alpha1.PodTraceSessionCustomValidator{Client: c}
			obj := &podtracev1alpha1.PodTraceSession{
				ObjectMeta: metav1.ObjectMeta{Name: "pts", Namespace: "default"},
				Spec: podtracev1alpha1.PodTraceSessionSpec{
					PodRefs:     tc.podRefs,
					Duration:    metav1.Duration{Duration: 5 * time.Minute},
					ExporterRef: corev1.LocalObjectReference{Name: "prod-otlp"},
				},
			}
			_, err := v.ValidateCreate(context.Background(), obj)
			if tc.wantError == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantError)
				return
			}
			if !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("expected error to contain %q, got %q", tc.wantError, err.Error())
			}
		})
	}
}

func TestPodTraceSessionValidator_NamespaceSelectorGrantWarns(t *testing.T) {
	grantedProd := grantNS("granted", "default")
	grantedProd.Labels = map[string]string{"tier": "prod"}
	ungrantedProd := grantNS("ungranted", "")
	ungrantedProd.Labels = map[string]string{"tier": "prod"}

	c := newClientWithExporter(t, "default", "prod-otlp", grantedProd, ungrantedProd)
	v := &webhookv1alpha1.PodTraceSessionCustomValidator{Client: c}
	obj := &podtracev1alpha1.PodTraceSession{
		ObjectMeta: metav1.ObjectMeta{Name: "pts", Namespace: "default"},
		Spec: podtracev1alpha1.PodTraceSessionSpec{
			Selector:          &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "prod"}},
			Duration:          metav1.Duration{Duration: 5 * time.Minute},
			ExporterRef:       corev1.LocalObjectReference{Name: "prod-otlp"},
		},
	}
	warnings, err := v.ValidateCreate(context.Background(), obj)
	if err != nil {
		t.Fatalf("namespaceSelector grant gap must warn, not error: %v", err)
	}
	joined := strings.Join([]string(warnings), " ")
	if !strings.Contains(joined, "matches 1 namespace(s) that do not grant") {
		t.Errorf("expected a warning counting the ungranted namespace, got %q", joined)
	}
	if strings.Contains(joined, "granted") {
		t.Errorf("a namespace matched only by label must not be named: %q", joined)
	}
}

func TestPodTraceSessionValidator_NamespaceSelectorGrantWarningNamesNamespacesSelectedByName(t *testing.T) {
	prod := map[string]string{"tier": "prod"}
	c := newClientWithExporter(t, "default", "prod-otlp",
		labelledGrantNS("payments", "", map[string]string{"tier": "prod", corev1.LabelMetadataName: "payments"}),
		labelledGrantNS("customer-acme", "", map[string]string{"tier": "prod", corev1.LabelMetadataName: "customer-acme"}),
	)
	v := &webhookv1alpha1.PodTraceSessionCustomValidator{Client: c}
	obj := &podtracev1alpha1.PodTraceSession{
		ObjectMeta: metav1.ObjectMeta{Name: "pts", Namespace: "default"},
		Spec: podtracev1alpha1.PodTraceSessionSpec{
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			NamespaceSelector: &metav1.LabelSelector{
				MatchLabels: prod,
				MatchExpressions: []metav1.LabelSelectorRequirement{{
					Key: corev1.LabelMetadataName, Operator: metav1.LabelSelectorOpIn, Values: []string{"payments"},
				}},
			},
			Duration:    metav1.Duration{Duration: 5 * time.Minute},
			ExporterRef: corev1.LocalObjectReference{Name: "prod-otlp"},
		},
	}
	warnings, err := v.ValidateCreate(context.Background(), obj)
	if err != nil {
		t.Fatalf("namespaceSelector grant gap must warn, not error: %v", err)
	}
	joined := strings.Join([]string(warnings), " ")
	if !strings.Contains(joined, "matches namespace(s) [payments] that do not grant") {
		t.Errorf("expected the warning to name the namespace the selector names, got %q", joined)
	}
	if strings.Contains(joined, "customer-acme") {
		t.Errorf("a namespace the selector does not match must not be reported: %q", joined)
	}
}

func TestPodTraceValidator_CrossNamespaceGrant(t *testing.T) {
	c := newClientWithExporter(t, "default", "prod-otlp", grantNS("team-b", ""))
	v := &webhookv1alpha1.PodTraceCustomValidator{Client: c}
	obj := &podtracev1alpha1.PodTrace{
		ObjectMeta: metav1.ObjectMeta{Name: "pt", Namespace: "default"},
		Spec: podtracev1alpha1.PodTraceSpec{
			PodRefs:     []podtracev1alpha1.PodRef{{Namespace: "team-b", Name: "victim"}},
			ExporterRef: corev1.LocalObjectReference{Name: "prod-otlp"},
		},
	}
	_, err := v.ValidateCreate(context.Background(), obj)
	if err == nil || !strings.Contains(err.Error(), "does not grant tracing") {
		t.Fatalf("expected cross-namespace grant rejection, got %v", err)
	}
}

func TestPodTraceScheduleValidator_CrossNamespaceGrant(t *testing.T) {
	c := newClientWithExporter(t, "default", "prod-otlp", grantNS("team-b", ""))
	v := &webhookv1alpha1.PodTraceScheduleCustomValidator{Client: c}
	obj := &podtracev1alpha1.PodTraceSchedule{
		ObjectMeta: metav1.ObjectMeta{Name: "sched", Namespace: "default"},
		Spec: podtracev1alpha1.PodTraceScheduleSpec{
			Schedule: "*/5 * * * *",
			SessionTemplate: podtracev1alpha1.PodTraceSessionTemplateSpec{
				Spec: podtracev1alpha1.PodTraceSessionSpec{
					PodRefs:     []podtracev1alpha1.PodRef{{Namespace: "team-b", Name: "victim"}},
					Duration:    metav1.Duration{Duration: 30 * time.Second},
					ExporterRef: corev1.LocalObjectReference{Name: "prod-otlp"},
				},
			},
		},
	}
	_, err := v.ValidateCreate(context.Background(), obj)
	if err == nil || !strings.Contains(err.Error(), "does not grant tracing") {
		t.Fatalf("expected schedule template grant rejection, got %v", err)
	}
}

func triggerScheduleWithNamespaceSelector(sel *metav1.LabelSelector) *podtracev1alpha1.PodTraceSchedule {
	return &podtracev1alpha1.PodTraceSchedule{
		ObjectMeta: metav1.ObjectMeta{Name: "sched", Namespace: "default"},
		Spec: podtracev1alpha1.PodTraceScheduleSpec{
			Trigger: &podtracev1alpha1.TriggerSpec{
				Sources: []podtracev1alpha1.TriggerSource{
					{Kind: podtracev1alpha1.TriggerSourceResourceAlert, MinSeverity: "critical"},
				},
				NamespaceSelector: sel,
			},
			SessionTemplate: podtracev1alpha1.PodTraceSessionTemplateSpec{
				Spec: podtracev1alpha1.PodTraceSessionSpec{
					Selector:    &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
					Duration:    metav1.Duration{Duration: 30 * time.Second},
					ExporterRef: corev1.LocalObjectReference{Name: "prod-otlp"},
				},
			},
		},
	}
}

func labelledGrantNS(name, grant string, labels map[string]string) *corev1.Namespace {
	ns := grantNS(name, grant)
	ns.Labels = labels
	return ns
}

func TestPodTraceScheduleValidator_TriggerNamespaceSelectorGrantWarns(t *testing.T) {
	prod := map[string]string{"tier": "prod"}
	c := newClientWithExporter(t, "default", "prod-otlp",
		labelledGrantNS("granted", "default", prod),
		labelledGrantNS("ungranted", "", prod),
		labelledGrantNS("unmatched", "", map[string]string{"tier": "dev"}),
	)
	v := &webhookv1alpha1.PodTraceScheduleCustomValidator{Client: c}
	obj := triggerScheduleWithNamespaceSelector(&metav1.LabelSelector{MatchLabels: prod})

	warnings, err := v.ValidateCreate(context.Background(), obj)
	if err != nil {
		t.Fatalf("trigger namespaceSelector grant gap must warn, not error: %v", err)
	}
	joined := strings.Join([]string(warnings), " ")
	if !strings.Contains(joined, "matches 1 namespace(s) that do not grant") || strings.Contains(joined, "ungranted") {
		t.Errorf("expected a warning counting, not naming, the ungranted namespace, got %q", joined)
	}
	if strings.Contains(joined, "unmatched") {
		t.Errorf("namespace outside the selector must not be reported: %q", joined)
	}
}

func TestPodTraceScheduleValidator_TriggerNamespaceSelectorFullyGrantedIsSilent(t *testing.T) {
	prod := map[string]string{"tier": "prod"}
	c := newClientWithExporter(t, "default", "prod-otlp",
		labelledGrantNS("granted", "default", prod),
		labelledGrantNS("wildcard", podtracev1alpha1.AllowTracingFromWildcard, prod),
	)
	v := &webhookv1alpha1.PodTraceScheduleCustomValidator{Client: c}
	obj := triggerScheduleWithNamespaceSelector(&metav1.LabelSelector{MatchLabels: prod})

	warnings, err := v.ValidateCreate(context.Background(), obj)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("fully granted selector must produce no warnings, got %v", warnings)
	}
}

func TestPodTraceScheduleValidator_TriggerWithoutNamespaceSelectorIsSilent(t *testing.T) {
	c := newClientWithExporter(t, "default", "prod-otlp", grantNS("team-b", ""))
	v := &webhookv1alpha1.PodTraceScheduleCustomValidator{Client: c}
	obj := triggerScheduleWithNamespaceSelector(nil)

	warnings, err := v.ValidateCreate(context.Background(), obj)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("same-namespace trigger must produce no warnings, got %v", warnings)
	}
}

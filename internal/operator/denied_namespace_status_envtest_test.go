//go:build envtest
// +build envtest

package operator

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func TestEnvtestASessionMatchingHundredsOfUngrantedNamespacesStillGetsAStatus(t *testing.T) {
	scheme, c, ns := setupSharedEnvtest(t)
	systemNS := ensureSystemNamespace(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ensureDefaultTracerConfig(t, c)
	ensureExporterConfig(t, c, ns, "prod-otlp")

	const count = 600
	labelKey := "podtrace.io/denied-status-envtest"
	prefix := "customer-workload-namespace-with-a-long-descriptive-name"
	for i := range count {
		target := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name:   fmt.Sprintf("%s-%04d", prefix, i),
			Labels: map[string]string{labelKey: "x"},
		}}
		if err := c.Create(ctx, target); err != nil {
			t.Fatalf("create namespace %d: %v", i, err)
		}
	}

	session := &podtracev1alpha1.PodTraceSession{
		ObjectMeta: metav1.ObjectMeta{Name: "wide", Namespace: ns},
		Spec: podtracev1alpha1.PodTraceSessionSpec{
			Selector:          &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{labelKey: "x"}},
			Duration:          metav1.Duration{Duration: time.Minute},
			ExporterRef:       corev1.LocalObjectReference{Name: "prod-otlp"},
		},
	}
	if err := c.Create(ctx, session); err != nil {
		t.Fatalf("create session: %v", err)
	}
	r := &PodTraceSessionReconciler{Client: c, APIReader: c, Scheme: scheme, SystemNamespace: systemNS}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: session.Name, Namespace: ns}}
	for range 2 {
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
	}

	var got podtracev1alpha1.PodTraceSession
	if err := c.Get(ctx, req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, ConditionReconciled)
	if got.Status.State != podtracev1alpha1.SessionStatePending || cond == nil || cond.Reason != "CrossNamespaceNotGranted" {
		t.Fatalf("state=%q reconciled=%+v, want Pending/CrossNamespaceNotGranted", got.Status.State, cond)
	}
	if !strings.Contains(cond.Message, fmt.Sprintf("%d namespace(s) excluded", count)) || strings.Contains(cond.Message, prefix) {
		t.Errorf("message should count the namespaces without naming them: %.300s", cond.Message)
	}
}

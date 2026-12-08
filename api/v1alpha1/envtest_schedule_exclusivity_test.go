//go:build envtest
// +build envtest

package v1alpha1_test

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func TestEnvtest_ScheduleRequiresExactlyOneOfScheduleOrTrigger(t *testing.T) {
	h := setupEnvtest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "schedule-exclusivity"}}
	if err := h.client.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create namespace: %v", err)
	}

	template := podtracev1alpha1.PodTraceSessionTemplateSpec{
		Spec: podtracev1alpha1.PodTraceSessionSpec{
			Selector:    &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			Duration:    metav1.Duration{Duration: 5 * time.Minute},
			ExporterRef: corev1.LocalObjectReference{Name: "x"},
		},
	}
	trigger := &podtracev1alpha1.TriggerSpec{
		Sources: []podtracev1alpha1.TriggerSource{{Kind: podtracev1alpha1.TriggerSourceOOMKill}},
	}

	cases := []struct {
		name     string
		schedule string
		trigger  *podtracev1alpha1.TriggerSpec
		accepted bool
	}{
		{"cron-only", "*/5 * * * *", nil, true},
		{"trigger-only", "", trigger, true},
		{"both", "*/5 * * * *", trigger, false},
		{"neither", "", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := &podtracev1alpha1.PodTraceSchedule{
				ObjectMeta: metav1.ObjectMeta{Name: c.name, Namespace: ns.Name},
				Spec: podtracev1alpha1.PodTraceScheduleSpec{
					Schedule:        c.schedule,
					Trigger:         c.trigger,
					SessionTemplate: template,
				},
			}
			err := h.client.Create(ctx, s)
			switch {
			case c.accepted && err != nil:
				t.Fatalf("create: %v", err)
			case !c.accepted && err == nil:
				t.Fatal("API server accepted a schedule without exactly one of schedule or trigger")
			case !c.accepted && !apierrors.IsInvalid(err):
				t.Fatalf("want Invalid, got %v", err)
			}
		})
	}
}

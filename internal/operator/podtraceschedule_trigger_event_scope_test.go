package operator

import (
	"context"
	"errors"
	"sort"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func selectsTier(tier string) func(*podtracev1alpha1.TriggerSpec) {
	return func(tr *podtracev1alpha1.TriggerSpec) {
		tr.NamespaceSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"tier": tier}}
	}
}

func wokenSchedules(reqs []reconcile.Request) []string {
	names := make([]string, 0, len(reqs))
	for _, req := range reqs {
		names = append(names, req.Namespace+"/"+req.Name)
	}
	sort.Strings(names)
	return names
}

func TestAnAlertEventWakesOnlySchedulesThatCouldFireOnIt(t *testing.T) {
	r := triggerReconciler(t,
		consentNamespace("prod", "obs", map[string]string{"tier": "prod"}),
		triggerSchedule("own-recorder", "prod"),
		cronSchedule("nightly", "prod"),
		triggerSchedule("granted-recorder", "obs", selectsTier("prod")),
		triggerSchedule("other-tier-recorder", "obs", selectsTier("staging")),
		triggerSchedule("ungranted-recorder", "team-a", selectsTier("prod")),
		triggerSchedule("local-recorder", "team-b"),
	)

	got := wokenSchedules(r.mapEventToTriggerSchedules(context.Background(), podtraceAlertEvent("prod", "checkout-1")))
	want := []string{"obs/granted-recorder", "prod/own-recorder"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("woke %v, want %v; one tenant's Events must not stall every other tenant's schedules", got, want)
	}
}

func TestAnUnparseableAlertEventWakesNothing(t *testing.T) {
	r := triggerReconciler(t, triggerSchedule("own-recorder", "prod"))
	ev := podtraceAlertEvent("prod", "checkout-1")
	ev.Source.Component = "someone-else"

	if reqs := r.mapEventToTriggerSchedules(context.Background(), ev); len(reqs) != 0 {
		t.Errorf("an Event no trigger can act on woke %v", reqs)
	}
}

func TestAnUnreadableEventNamespaceStillWakesItsOwnSchedules(t *testing.T) {
	scheme := newOperatorScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(
			consentNamespace("prod", "obs", map[string]string{"tier": "prod"}),
			triggerSchedule("own-recorder", "prod"),
			triggerSchedule("granted-recorder", "obs", selectsTier("prod")),
			triggerSchedule("second-granted-recorder", "obs", selectsTier("prod")),
		).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*corev1.Namespace); ok {
					return errors.New("apiserver down")
				}
				return cl.Get(ctx, key, obj, opts...)
			},
		}).Build()
	r := &PodTraceScheduleReconciler{Client: c, Scheme: scheme}

	got := wokenSchedules(r.mapEventToTriggerSchedules(context.Background(), podtraceAlertEvent("prod", "checkout-1")))
	if len(got) != 1 || got[0] != "prod/own-recorder" {
		t.Errorf("woke %v, want only prod/own-recorder; the resync catches the rest", got)
	}
}

func TestTriggerSelectsNamespace(t *testing.T) {
	granted := consentNamespace("prod", "obs", map[string]string{"tier": "prod"})
	terminating := granted.DeepCopy()
	now := metav1.Now()
	terminating.DeletionTimestamp = &now
	bogus := triggerSchedule("bogus", "obs", func(tr *podtracev1alpha1.TriggerSpec) {
		tr.NamespaceSelector = &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "tier", Operator: "Bogus"}}}
	})

	cases := []struct {
		name string
		sch  *podtracev1alpha1.PodTraceSchedule
		ns   *corev1.Namespace
		want bool
	}{
		{"selected and granted", triggerSchedule("a", "obs", selectsTier("prod")), granted, true},
		{"not selected", triggerSchedule("a", "obs", selectsTier("staging")), granted, false},
		{"selected but not granted", triggerSchedule("a", "team-a", selectsTier("prod")), granted, false},
		{"terminating", triggerSchedule("a", "obs", selectsTier("prod")), terminating, false},
		{"selector does not parse", bogus, granted, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := triggerSelectsNamespace(tc.sch, tc.ns); got != tc.want {
				t.Errorf("triggerSelectsNamespace = %v, want %v", got, tc.want)
			}
		})
	}
}

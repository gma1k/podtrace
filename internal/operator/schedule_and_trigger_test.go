package operator

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func scheduleAndTrigger() *podtracev1alpha1.PodTraceSchedule {
	return &podtracev1alpha1.PodTraceSchedule{
		ObjectMeta: metav1.ObjectMeta{
			Name: "both", Namespace: "default", UID: "both-uid",
			CreationTimestamp: metav1.NewTime(fixedScheduleNow.Add(-time.Hour)),
		},
		Spec: podtracev1alpha1.PodTraceScheduleSpec{
			Schedule: "* * * * *",
			Trigger: &podtracev1alpha1.TriggerSpec{
				Sources: []podtracev1alpha1.TriggerSource{{Kind: podtracev1alpha1.TriggerSourceOOMKill}},
			},
		},
	}
}

func TestScheduleReconcile_AStoredScheduleWithBothKeepsRunningItsTrigger(t *testing.T) {
	r, _ := newScheduleReconciler(t, scheduleAndTrigger())
	r.nowFn = func() time.Time { return fixedScheduleNow }
	ctx := context.Background()
	key := types.NamespacedName{Name: "both", Namespace: "default"}

	res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res.RequeueAfter != triggerResyncInterval {
		t.Fatalf("result = %+v, want the trigger resync", res)
	}

	var got podtracev1alpha1.PodTraceSchedule
	if err := r.Get(ctx, key, &got); err != nil {
		t.Fatal(err)
	}
	cond := findCondition(got.Status.Conditions, ConditionDegraded)
	if cond == nil || cond.Status != metav1.ConditionFalse {
		t.Fatalf("Degraded = %+v, want False: the trigger runs as it did before", cond)
	}
	var sessions podtracev1alpha1.PodTraceSessionList
	if err := r.List(ctx, &sessions); err != nil {
		t.Fatal(err)
	}
	if len(sessions.Items) != 0 {
		t.Errorf("%d session(s) created from the ignored cron schedule", len(sessions.Items))
	}
}

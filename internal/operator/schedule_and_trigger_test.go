package operator

import (
	"context"
	"errors"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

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

func TestScheduleReconcile_ScheduleAndTriggerTogetherAreRefused(t *testing.T) {
	r, _ := newScheduleReconciler(t, scheduleAndTrigger())
	r.nowFn = func() time.Time { return fixedScheduleNow }
	ctx := context.Background()
	key := types.NamespacedName{Name: "both", Namespace: "default"}

	res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res != (ctrl.Result{}) {
		t.Fatalf("result = %+v, want no requeue", res)
	}

	var got podtracev1alpha1.PodTraceSchedule
	if err := r.Get(ctx, key, &got); err != nil {
		t.Fatal(err)
	}
	cond := findCondition(got.Status.Conditions, ConditionDegraded)
	if cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != "ScheduleAndTrigger" {
		t.Fatalf("Degraded = %+v, want True/ScheduleAndTrigger", cond)
	}
	var sessions podtracev1alpha1.PodTraceSessionList
	if err := r.List(ctx, &sessions); err != nil {
		t.Fatal(err)
	}
	if len(sessions.Items) != 0 {
		t.Errorf("%d session(s) created for a schedule that sets both schedule and trigger", len(sessions.Items))
	}
}

func TestScheduleReconcile_ScheduleAndTriggerStatusWriteFailureIsReturned(t *testing.T) {
	s := newOperatorScheme(t)
	c := fake.NewClientBuilder().WithScheme(s).
		WithStatusSubresource(&podtracev1alpha1.PodTraceSchedule{}).
		WithObjects(scheduleAndTrigger()).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
				return errInjected
			},
		}).Build()
	r := &PodTraceScheduleReconciler{Client: c, Scheme: s, nowFn: func() time.Time { return fixedScheduleNow }}
	_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "both", Namespace: "default"}})
	if !errors.Is(err, errInjected) {
		t.Errorf("reconcile error = %v, want the status write failure", err)
	}
}

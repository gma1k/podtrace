package operator

import (
	"context"
	"reflect"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func sessionNamed(namespace, name string) *podtracev1alpha1.PodTraceSession {
	return &podtracev1alpha1.PodTraceSession{ObjectMeta: metav1.ObjectMeta{
		Name: name, Namespace: namespace, UID: types.UID("uid-" + name),
	}}
}

func slotJob(name, sessionName, sessionUID, node string, backoffLimit int32, status batchv1.JobStatus) *batchv1.Job {
	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: sessMoreSysNS,
			Labels: map[string]string{
				LabelManagedBy:   ManagedByValue,
				LabelComponent:   ComponentSession,
				LabelSessionName: sessionName,
				LabelSessionNS:   "default",
				LabelSessionUID:  sessionUID,
				LabelNodeName:    node,
			},
		},
		Spec:   batchv1.JobSpec{BackoffLimit: &backoffLimit},
		Status: status,
	}
}

func slotReconciler(t *testing.T, objects ...client.Object) *PodTraceSessionReconciler {
	t.Helper()
	scheme := newOperatorScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
	return &PodTraceSessionReconciler{Client: c, Scheme: scheme, SystemNamespace: sessMoreSysNS}
}

func TestNodesAtCapacityCountsAJobThatRetriesAFailedPod(t *testing.T) {
	r := slotReconciler(t,
		slotJob("retrying", "other", "uid-other", "n1", 2, batchv1.JobStatus{Failed: 1, Active: 1}),
		slotJob("in-backoff", "third", "uid-third", "n2", 2, batchv1.JobStatus{Failed: 2}),
		slotJob("exhausted", "fourth", "uid-fourth", "n3", 2, batchv1.JobStatus{Failed: 3}),
		slotJob("deadline", "fifth", "uid-fifth", "n4", 2, batchv1.JobStatus{
			Failed:     1,
			Conditions: []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: corev1.ConditionTrue}},
		}),
	)

	over, err := r.nodesAtCapacity(context.Background(), []string{"n1", "n2", "n3", "n4"}, 1, sessionNamed("default", "s"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(over, []string{"n1", "n2"}) {
		t.Errorf("nodes at capacity = %v, want n1 and n2, whose Jobs are still within their backoff limit", over)
	}
}

func TestNodesAtCapacityCountsTheJobsOfAnEarlierSessionWithTheSameName(t *testing.T) {
	self := sessionNamed("default", "s")
	r := slotReconciler(t,
		slotJob(SessionJobName("uid-gone", "n1"), "s", "uid-gone", "n1", 0, batchv1.JobStatus{Active: 1}),
		slotJob(SessionJobName(self.UID, "n2"), "s", string(self.UID), "n2", 0, batchv1.JobStatus{Active: 1}),
	)

	over, err := r.nodesAtCapacity(context.Background(), []string{"n1", "n2"}, 1, self)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(over, []string{"n1"}) {
		t.Errorf("nodes at capacity = %v, want n1, held by the deleted session's Job, but not n2, held by the session itself", over)
	}
}

func TestActiveSessionsInNamespaceDoesNotAdmitARecreatedSession(t *testing.T) {
	self := sessionNamed("default", "s")
	r := slotReconciler(t,
		slotJob(SessionJobName("uid-gone", "n1"), "s", "uid-gone", "n1", 0, batchv1.JobStatus{Active: 1}),
	)

	active, admitted, err := r.activeSessionsInNamespace(context.Background(), self)
	if err != nil {
		t.Fatal(err)
	}
	if admitted || active != 1 {
		t.Errorf("active=%d admitted=%v, want the earlier session counted and the new one not admitted", active, admitted)
	}
}

func TestActiveSessionsInNamespaceAdmitsTheSessionsOwnJob(t *testing.T) {
	self := sessionNamed("default", "s")
	unlabelledUID := slotJob("legacy", "older", "", "n2", 0, batchv1.JobStatus{Active: 1})
	r := slotReconciler(t,
		slotJob(SessionJobName(self.UID, "n1"), "s", string(self.UID), "n1", 0, batchv1.JobStatus{Active: 1}),
		unlabelledUID,
	)

	active, admitted, err := r.activeSessionsInNamespace(context.Background(), self)
	if err != nil {
		t.Fatal(err)
	}
	if !admitted || active != 1 {
		t.Errorf("active=%d admitted=%v, want the session admitted and the Job without a UID label counted by name", active, admitted)
	}
}

func TestSessionReconcileHeldForCapacityCreatesNothing(t *testing.T) {
	s := sessMoreSession(func(s *podtracev1alpha1.PodTraceSession) { s.CreationTimestamp = pendingDeadlineCreated })
	r := capacityBlockedReconciler(t, pendingDeadlineCreated.Add(time.Minute), s)

	res, err := sessMoreReconcile(t, r)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res.RequeueAfter != heldSessionResync {
		t.Errorf("requeue after %s, want %s", res.RequeueAfter, heldSessionResync)
	}
	var serviceAccounts corev1.ServiceAccountList
	if err := r.List(context.Background(), &serviceAccounts); err != nil {
		t.Fatal(err)
	}
	var roles rbacv1.RoleList
	if err := r.List(context.Background(), &roles); err != nil {
		t.Fatal(err)
	}
	var bundles corev1.ConfigMapList
	if err := r.List(context.Background(), &bundles); err != nil {
		t.Fatal(err)
	}
	if len(serviceAccounts.Items)+len(roles.Items)+len(bundles.Items) != 0 {
		t.Errorf("a held session created %d ServiceAccount(s), %d Role(s) and %d ConfigMap(s)",
			len(serviceAccounts.Items), len(roles.Items), len(bundles.Items))
	}
	got := (&fakeGetter{r: r}).session(t)
	cond := meta.FindStatusCondition(got.Status.Conditions, ConditionDegraded)
	if got.Status.State != podtracev1alpha1.SessionStatePending || cond == nil || cond.Reason != reasonNodeCapacity {
		t.Errorf("state=%q degraded=%+v, want Pending/NodeCapacity", got.Status.State, cond)
	}
}

func TestSessionReconcileStartedSessionIsNotHeldByNodeCapacity(t *testing.T) {
	s := fannedOutSession()
	objects := sessMoreFanOutObjects()
	objects[2].(*podtracev1alpha1.TracerConfig).Spec.MaxConcurrentSessionsPerNode = 1
	other := runningSessionJob(sessMoreSession(func(o *podtracev1alpha1.PodTraceSession) {
		o.Name, o.UID = "other", "uid-other"
	}), "n1")
	objects = append(objects, s, runningSessionJob(s, "n1"), other)
	r := frozenTargetsReconciler(t, objects...)

	if _, err := sessMoreReconcile(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	got := (&fakeGetter{r: r}).session(t)
	if cond := meta.FindStatusCondition(got.Status.Conditions, ConditionDegraded); cond != nil && cond.Reason == reasonNodeCapacity {
		t.Errorf("a started session was held at node capacity: %+v", cond)
	}
	if got.Status.State != podtracev1alpha1.SessionStateRunning {
		t.Errorf("state = %q, want Running", got.Status.State)
	}
}

func TestSessionSlotFreedPredicate(t *testing.T) {
	running := slotJob("j", "s", "uid-s", "n1", 0, batchv1.JobStatus{Active: 1})
	done := running.DeepCopy()
	done.Status = batchv1.JobStatus{Succeeded: 1}
	foreign := running.DeepCopy()
	foreign.Labels = map[string]string{"app": "batch"}
	foreignDone := foreign.DeepCopy()
	foreignDone.Status = batchv1.JobStatus{Succeeded: 1}
	p := sessionSlotFreedPredicate()

	cases := []struct {
		name string
		got  bool
		want bool
	}{
		{"JobFinishes", p.Update(event.UpdateEvent{ObjectOld: running, ObjectNew: done}), true},
		{"JobKeepsRunning", p.Update(event.UpdateEvent{ObjectOld: running, ObjectNew: running.DeepCopy()}), false},
		{"FinishedJobChangesAgain", p.Update(event.UpdateEvent{ObjectOld: done, ObjectNew: done.DeepCopy()}), false},
		{"OtherJobFinishes", p.Update(event.UpdateEvent{ObjectOld: foreign, ObjectNew: foreignDone}), false},
		{"NotAJob", p.Update(event.UpdateEvent{ObjectOld: &corev1.Pod{}, ObjectNew: &corev1.Pod{}}), false},
		{"SessionJobDeleted", p.Delete(event.DeleteEvent{Object: running}), true},
		{"OtherJobDeleted", p.Delete(event.DeleteEvent{Object: foreign}), false},
		{"Create", p.Create(event.CreateEvent{Object: running}), false},
		{"Generic", p.Generic(event.GenericEvent{Object: running}), false},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}

func heldSession(name, reason string, mutate func(*podtracev1alpha1.PodTraceSession)) *podtracev1alpha1.PodTraceSession {
	s := sessionNamed("default", name)
	s.Status.State = podtracev1alpha1.SessionStatePending
	s.Status.Conditions = []metav1.Condition{{Type: ConditionDegraded, Status: metav1.ConditionTrue, Reason: reason}}
	if mutate != nil {
		mutate(s)
	}
	return s
}

func TestHeldSessionsForFreedSlotWakesOnlySessionsWaitingForASlot(t *testing.T) {
	r := slotReconciler(t,
		heldSession("node-held", reasonNodeCapacity, nil),
		heldSession("namespace-held", reasonNamespaceCapacity, nil),
		heldSession("exporter-missing", "ExporterNotFound", nil),
		heldSession("recovered", reasonNodeCapacity, func(s *podtracev1alpha1.PodTraceSession) {
			s.Status.Conditions[0].Status = metav1.ConditionFalse
		}),
		heldSession("started", reasonNodeCapacity, func(s *podtracev1alpha1.PodTraceSession) {
			s.Status.Jobs = []podtracev1alpha1.SessionJobRef{{Node: "n1"}}
		}),
		heldSession("failed", reasonNodeCapacity, func(s *podtracev1alpha1.PodTraceSession) {
			s.Status.State = podtracev1alpha1.SessionStateFailed
		}),
		sessionNamed("default", "no-conditions"),
	)

	var woken []string
	for _, req := range r.heldSessionsForFreedSlot(context.Background(), &batchv1.Job{}) {
		woken = append(woken, req.Name)
	}
	if !reflect.DeepEqual(woken, []string{"namespace-held", "node-held"}) {
		t.Errorf("woke %v, want only the two sessions held for capacity", woken)
	}
}

func TestHeldSessionsForFreedSlotListErrorWakesNothing(t *testing.T) {
	r := slotReconciler(t)
	r.Client = fake.NewClientBuilder().Build()
	if got := r.heldSessionsForFreedSlot(context.Background(), &batchv1.Job{}); got != nil {
		t.Errorf("woke %v without being able to list sessions", got)
	}
}

func TestHoldForCapacityReturnsAFailedSlotCount(t *testing.T) {
	scheme := newOperatorScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*batchv1.JobList); ok {
				return errInternal()
			}
			return cl.List(ctx, list, opts...)
		},
	}).Build()
	r := &PodTraceSessionReconciler{Client: c, Scheme: scheme, SystemNamespace: sessMoreSysNS}
	tc := &podtracev1alpha1.TracerConfig{Spec: podtracev1alpha1.TracerConfigSpec{MaxConcurrentSessionsPerNode: 1}}

	if _, held, err := r.holdForCapacity(context.Background(), sessionNamed("default", "s"), tc, []string{"n1"}); err == nil || held {
		t.Errorf("held=%v err=%v, want the Job list error and no hold", held, err)
	}
}

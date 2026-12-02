package operator

import (
	"context"
	"errors"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func namespaceBoundObjects(limit int32, extra ...client.Object) []client.Object {
	objects := sessMoreFanOutObjects()
	tc := objects[2].(*podtracev1alpha1.TracerConfig)
	tc.Spec.Session.MaxActiveSessionsPerNamespace = limit
	return append(objects, extra...)
}

func otherSession(name string) *podtracev1alpha1.PodTraceSession {
	return sessMoreSession(func(o *podtracev1alpha1.PodTraceSession) {
		o.Name, o.UID = name, types.UID("uid-"+name)
	})
}

func succeededJob(job *batchv1.Job) *batchv1.Job {
	job.Status = batchv1.JobStatus{Succeeded: 1}
	return job
}

func sessionJobCount(t *testing.T, r *PodTraceSessionReconciler, sessionName string) int {
	t.Helper()
	var jobs batchv1.JobList
	if err := r.List(context.Background(), &jobs, client.MatchingLabels{LabelSessionName: sessionName}); err != nil {
		t.Fatalf("list jobs: %v", err)
	}
	return len(jobs.Items)
}

func TestNamespaceBoundHoldsANewSessionWhileAnotherRuns(t *testing.T) {
	s := sessMoreSession(func(s *podtracev1alpha1.PodTraceSession) { s.CreationTimestamp = pendingDeadlineCreated })
	r := frozenTargetsReconciler(t, namespaceBoundObjects(1, s, runningSessionJob(otherSession("other"), "n2"))...)
	r.nowFn = func() time.Time { return pendingDeadlineCreated.Add(time.Minute) }

	res, err := sessMoreReconcile(t, r)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res.RequeueAfter == 0 {
		t.Fatal("a session held by the namespace bound must requeue")
	}
	got := (&fakeGetter{r: r}).session(t)
	cond := meta.FindStatusCondition(got.Status.Conditions, ConditionDegraded)
	if cond == nil || cond.Reason != "NamespaceCapacity" {
		t.Fatalf("degraded condition = %+v, want NamespaceCapacity", cond)
	}
	if got.Status.State != podtracev1alpha1.SessionStatePending {
		t.Fatalf("a held session shows state %q, want Pending", got.Status.State)
	}
	if n := sessionJobCount(t, r, "s"); n != 0 {
		t.Fatalf("a held session created %d Job(s)", n)
	}
}

func TestNamespaceBoundFailsASessionStillHeldAfterTheDeadline(t *testing.T) {
	s := sessMoreSession(func(s *podtracev1alpha1.PodTraceSession) { s.CreationTimestamp = pendingDeadlineCreated })
	r := frozenTargetsReconciler(t, namespaceBoundObjects(1, s, runningSessionJob(otherSession("other"), "n2"))...)

	if _, err := sessMoreReconcile(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	got := (&fakeGetter{r: r}).session(t)
	if got.Status.State != podtracev1alpha1.SessionStateFailed {
		t.Fatalf("state = %q, want Failed", got.Status.State)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, ConditionDegraded)
	if cond == nil || cond.Reason != "NamespaceCapacityDeadlineExceeded" {
		t.Fatalf("degraded condition = %+v, want NamespaceCapacityDeadlineExceeded", cond)
	}
}

func TestNamespaceBoundAdmitsASessionWhenOthersFinishedOrLiveElsewhere(t *testing.T) {
	foreign := otherSession("foreign")
	foreign.Namespace = "team-b"
	s := sessMoreSession(nil)
	r := frozenTargetsReconciler(t, namespaceBoundObjects(1, s,
		succeededJob(runningSessionJob(otherSession("done"), "n2")),
		runningSessionJob(foreign, "n2"),
	)...)

	if _, err := sessMoreReconcile(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if n := sessionJobCount(t, r, "s"); n != 1 {
		t.Fatalf("session created %d Job(s), want 1", n)
	}
}

func TestNamespaceBoundNeverHoldsASessionThatAlreadyRuns(t *testing.T) {
	s := sessMoreSession(nil)
	r := frozenTargetsReconciler(t, namespaceBoundObjects(1, s,
		runningSessionJob(s, "n1"),
		runningSessionJob(otherSession("other"), "n2"),
	)...)

	if _, err := sessMoreReconcile(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	got := (&fakeGetter{r: r}).session(t)
	if cond := meta.FindStatusCondition(got.Status.Conditions, ConditionDegraded); cond != nil && cond.Reason == "NamespaceCapacity" {
		t.Fatalf("a running session was held by the namespace bound: %+v", cond)
	}
}

func TestNamespaceBoundUnsetAdmitsEverySession(t *testing.T) {
	s := sessMoreSession(nil)
	r := frozenTargetsReconciler(t, namespaceBoundObjects(0, s,
		runningSessionJob(otherSession("a"), "n2"),
		runningSessionJob(otherSession("b"), "n2"),
	)...)

	if _, err := sessMoreReconcile(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if n := sessionJobCount(t, r, "s"); n != 1 {
		t.Fatalf("session created %d Job(s), want 1", n)
	}
}

func TestNamespaceBoundJobListErrorFailsTheReconcile(t *testing.T) {
	scheme := newOperatorScheme(t)
	s := sessMoreSession(nil)
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&podtracev1alpha1.PodTraceSession{}).
		WithObjects(namespaceBoundObjects(1, s)...).
		WithInterceptorFuncs(interceptor.Funcs{
			List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*batchv1.JobList); ok {
					listOpts := &client.ListOptions{}
					for _, o := range opts {
						o.ApplyToList(listOpts)
					}
					if listOpts.LabelSelector != nil && hasSessionNSRequirement(listOpts) && !hasSessionNameRequirement(listOpts) {
						return errors.New("apiserver down")
					}
				}
				return cl.List(ctx, list, opts...)
			},
		}).Build()
	r := &PodTraceSessionReconciler{Client: c, Scheme: scheme, SystemNamespace: sessMoreSysNS,
		nowFn: func() time.Time { return pendingDeadlineCreated.Time }}

	if _, err := sessMoreReconcile(t, r); err == nil {
		t.Fatal("a failed Job list must fail the reconcile rather than admit the session")
	}
}

func hasSessionNSRequirement(o *client.ListOptions) bool {
	_, ok := o.LabelSelector.RequiresExactMatch(LabelSessionNS)
	return ok
}

func hasSessionNameRequirement(o *client.ListOptions) bool {
	_, ok := o.LabelSelector.RequiresExactMatch(LabelSessionName)
	return ok
}

func TestActiveSessionsInNamespaceTracerConfigListError(t *testing.T) {
	scheme := newOperatorScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithInterceptorFuncs(interceptor.Funcs{
			List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*podtracev1alpha1.TracerConfigList); ok {
					return errors.New("apiserver down")
				}
				return cl.List(ctx, list, opts...)
			},
		}).Build()
	r := &PodTraceSessionReconciler{Client: c, Scheme: scheme, SystemNamespace: sessMoreSysNS}

	if _, _, err := r.activeSessionsInNamespace(context.Background(), sessMoreSession(nil)); err == nil {
		t.Fatal("expected the TracerConfig list error to propagate")
	}
}

func TestEffectiveMaxActiveSessionsPerNamespace(t *testing.T) {
	if got := effectiveMaxActiveSessionsPerNamespace(nil); got != 0 {
		t.Errorf("nil TracerConfig = %d, want 0", got)
	}
	tc := &podtracev1alpha1.TracerConfig{Spec: podtracev1alpha1.TracerConfigSpec{
		Session: podtracev1alpha1.SessionRuntimeSpec{MaxActiveSessionsPerNamespace: 3},
	}}
	if got := effectiveMaxActiveSessionsPerNamespace(tc); got != 3 {
		t.Errorf("got %d, want 3", got)
	}
}

func TestNamespaceBoundLetsAFinishedSessionCompleteWhileAnotherRuns(t *testing.T) {
	s := sessMoreSession(func(s *podtracev1alpha1.PodTraceSession) {
		s.CreationTimestamp = pendingDeadlineCreated
		s.Status.State = podtracev1alpha1.SessionStateRunning
		s.Status.Jobs = []podtracev1alpha1.SessionJobRef{{Node: "n1", Name: "pts-s-n1"}}
	})
	r := frozenTargetsReconciler(t, namespaceBoundObjects(1, s,
		succeededJob(runningSessionJob(s, "n1")),
		runningSessionJob(otherSession("other"), "n2"),
	)...)

	if _, err := sessMoreReconcile(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	got := (&fakeGetter{r: r}).session(t)
	if got.Status.State != podtracev1alpha1.SessionStateCompleted {
		t.Fatalf("state = %q with conditions %+v, want Completed", got.Status.State, got.Status.Conditions)
	}
}

func TestNamespaceBoundCountsJobsTheCacheHasNotSeenYet(t *testing.T) {
	s := sessMoreSession(func(s *podtracev1alpha1.PodTraceSession) { s.CreationTimestamp = pendingDeadlineCreated })
	r := frozenTargetsReconciler(t, namespaceBoundObjects(1, s)...)
	r.nowFn = func() time.Time { return pendingDeadlineCreated.Add(time.Minute) }
	r.APIReader = fake.NewClientBuilder().WithScheme(r.Scheme).
		WithObjects(runningSessionJob(otherSession("other"), "n2")).Build()

	if _, err := sessMoreReconcile(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if n := sessionJobCount(t, r, "s"); n != 0 {
		t.Fatalf("a session was admitted past the bound on a stale cache, created %d Job(s)", n)
	}
}

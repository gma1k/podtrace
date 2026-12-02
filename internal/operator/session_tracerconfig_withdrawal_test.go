package operator

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

const pinnedFleetNamespace = "fleet-b"

func pinnedTracerConfig(grantsDefault bool, image string) *podtracev1alpha1.TracerConfig {
	tc := &podtracev1alpha1.TracerConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "regulated"},
		Spec:       podtracev1alpha1.TracerConfigSpec{Image: image, SystemNamespace: pinnedFleetNamespace},
	}
	if grantsDefault {
		tc.Annotations = map[string]string{podtracev1alpha1.AllowSessionsFromAnnotation: "default"}
	}
	return tc
}

func pinnedSession(terminal bool) *podtracev1alpha1.PodTraceSession {
	return sessMoreSession(func(s *podtracev1alpha1.PodTraceSession) {
		s.Spec.TracerConfigRef = &corev1.LocalObjectReference{Name: "regulated"}
		if terminal {
			done := metav1.Now()
			s.Status.State = podtracev1alpha1.SessionStateFailed
			s.Status.CompletionTime = &done
		}
	})
}

func pinnedJob(s *podtracev1alpha1.PodTraceSession, node string, finished bool) *batchv1.Job {
	job := runningSessionJob(s, node)
	job.Namespace = pinnedFleetNamespace
	if finished {
		job.Status = batchv1.JobStatus{Succeeded: 1}
	}
	return job
}

func withdrawalReconciler(t *testing.T, funcs interceptor.Funcs, objects ...client.Object) *PodTraceSessionReconciler {
	t.Helper()
	scheme := newOperatorScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&podtracev1alpha1.PodTraceSession{}).
		WithObjects(append(sessMoreFanOutObjects(), objects...)...).
		WithInterceptorFuncs(funcs).Build()
	return &PodTraceSessionReconciler{Client: c, Scheme: scheme, SystemNamespace: sessMoreSysNS}
}

func jobExists(t *testing.T, r *PodTraceSessionReconciler, job *batchv1.Job) bool {
	t.Helper()
	return exists(t, r.Client, job.DeepCopy())
}

func TestARevokedSessionEntitlementStopsTheRunningJobs(t *testing.T) {
	s := pinnedSession(false)
	running, done := pinnedJob(s, "n1", false), pinnedJob(s, "n2", true)
	r := withdrawalReconciler(t, interceptor.Funcs{}, s, pinnedTracerConfig(false, "ghcr.io/gma1k/podtrace:test"), running, done)

	if _, err := sessMoreReconcile(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	got := (&fakeGetter{r: r}).session(t)
	if cond := meta.FindStatusCondition(got.Status.Conditions, ConditionDegraded); got.Status.State != podtracev1alpha1.SessionStateFailed || cond == nil || cond.Reason != "TracerConfigUnresolved" {
		t.Fatalf("state %q condition %+v, want Failed TracerConfigUnresolved", got.Status.State, cond)
	}
	if jobExists(t, r, running) {
		t.Error("the Job kept running under a TracerConfig that no longer entitles the session's namespace")
	}
	if !jobExists(t, r, done) {
		t.Error("a finished Job, and the report it holds, was deleted")
	}
}

func TestADisallowedTracerConfigImageStopsTheRunningJobs(t *testing.T) {
	s := pinnedSession(false)
	running := pinnedJob(s, "n1", false)
	r := withdrawalReconciler(t, interceptor.Funcs{}, s, pinnedTracerConfig(true, "registry.example.com/other:1"), running)

	if _, err := sessMoreReconcile(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if jobExists(t, r, running) {
		t.Error("the Job kept running an image the allowlist now refuses")
	}
}

func TestAMissingTracerConfigLeavesTheRunningJobsAlone(t *testing.T) {
	s := pinnedSession(false)
	running := pinnedJob(s, "n1", false)
	r := withdrawalReconciler(t, interceptor.Funcs{}, s, running)

	if _, err := sessMoreReconcile(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if got := (&fakeGetter{r: r}).session(t); got.Status.State != podtracev1alpha1.SessionStateFailed {
		t.Fatalf("state = %q, want Failed", got.Status.State)
	}
	if !jobExists(t, r, running) {
		t.Error("a TracerConfig that merely no longer resolves stopped a running Job")
	}
}

func TestARevokedEntitlementStopsJobsATerminalSessionStillRuns(t *testing.T) {
	s := pinnedSession(true)
	running := pinnedJob(s, "n1", false)
	r := withdrawalReconciler(t, interceptor.Funcs{}, s, pinnedTracerConfig(false, "ghcr.io/gma1k/podtrace:test"), running)

	if _, err := sessMoreReconcile(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if jobExists(t, r, running) {
		t.Error("a terminal session's Job kept running after its entitlement was revoked")
	}
	got := (&fakeGetter{r: r}).session(t)
	if reason, message := sessionReconciledReason(got); reason != "TracerConfigWithdrawn" || !strings.Contains(message, "not entitled") {
		t.Errorf("Reconciled = %s: %q, want TracerConfigWithdrawn explaining the entitlement", reason, message)
	}
}

func TestAnEntitledTerminalSessionKeepsItsRunningJobs(t *testing.T) {
	s := pinnedSession(true)
	running := pinnedJob(s, "n1", false)
	r := withdrawalReconciler(t, interceptor.Funcs{}, s, pinnedTracerConfig(true, "ghcr.io/gma1k/podtrace:test"), running)

	if _, err := sessMoreReconcile(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if !jobExists(t, r, running) {
		t.Error("a Job still entitled to run was stopped")
	}
}

func TestStoppingWithdrawnJobsFailsTheReconcileOnDeleteError(t *testing.T) {
	s := pinnedSession(false)
	r := withdrawalReconciler(t, interceptor.Funcs{
		Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, ok := obj.(*batchv1.Job); ok {
				return errors.New("apiserver down")
			}
			return cl.Delete(ctx, obj, opts...)
		},
	}, s, pinnedTracerConfig(false, "ghcr.io/gma1k/podtrace:test"), pinnedJob(s, "n1", false))

	if _, err := sessMoreReconcile(t, r); err == nil {
		t.Fatal("a Job that could not be stopped must fail the reconcile so it is retried")
	}
}

func TestATerminalSessionWithdrawalCheckFailureIsRetried(t *testing.T) {
	s := pinnedSession(true)
	r := withdrawalReconciler(t, interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*podtracev1alpha1.TracerConfig); ok {
				return errors.New("apiserver down")
			}
			return cl.Get(ctx, key, obj, opts...)
		},
	}, s, pinnedTracerConfig(true, "ghcr.io/gma1k/podtrace:test"), pinnedJob(s, "n1", false))

	if _, err := sessMoreReconcile(t, r); err == nil {
		t.Fatal("a failed TracerConfig read must be retried, not read as still entitled")
	}
}

func TestATerminalSessionWithdrawalStopFailureIsRetried(t *testing.T) {
	s := pinnedSession(true)
	r := withdrawalReconciler(t, interceptor.Funcs{
		Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			return errors.New("apiserver down")
		},
	}, s, pinnedTracerConfig(false, "ghcr.io/gma1k/podtrace:test"), pinnedJob(s, "n1", false))

	if _, err := sessMoreReconcile(t, r); err == nil {
		t.Fatal("a Job that could not be stopped must fail the reconcile so it is retried")
	}
}

func TestStopRunningSessionJobsTracerConfigListError(t *testing.T) {
	r := withdrawalReconciler(t, interceptor.Funcs{
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*podtracev1alpha1.TracerConfigList); ok {
				return errors.New("apiserver down")
			}
			return cl.List(ctx, list, opts...)
		},
	})

	if _, err := r.stopRunningSessionJobs(context.Background(), pinnedSession(false)); err == nil {
		t.Fatal("expected the TracerConfig list error")
	}
}

func TestStopRunningSessionJobsJobListError(t *testing.T) {
	r := withdrawalReconciler(t, interceptor.Funcs{
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*batchv1.JobList); ok {
				return errors.New("apiserver down")
			}
			return cl.List(ctx, list, opts...)
		},
	})

	if _, err := r.stopRunningSessionJobs(context.Background(), pinnedSession(false)); err == nil {
		t.Fatal("expected the Job list error")
	}
}

func TestTracerConfigWithdrawnWithoutRunningNodes(t *testing.T) {
	r := withdrawalReconciler(t, interceptor.Funcs{})
	got, err := r.tracerConfigWithdrawn(context.Background(), pinnedSession(true), nil)
	if err != nil || got != nil {
		t.Errorf("got %v, %v; with nothing running there is nothing to withdraw", got, err)
	}
}

func TestRunningJobNodes(t *testing.T) {
	s := pinnedSession(false)
	unlabelled := pinnedJob(s, "n9", false)
	delete(unlabelled.Labels, LabelNodeName)
	jobs := []batchv1.Job{
		*pinnedJob(s, "n2", false),
		*pinnedJob(s, "n1", false),
		*pinnedJob(s, "n3", true),
		*pinnedJob(s, "n1", false),
		*unlabelled,
	}
	if got := runningJobNodes(jobs); !reflect.DeepEqual(got, []string{"n1", "n2"}) {
		t.Errorf("runningJobNodes = %v, want [n1 n2]", got)
	}
}

func TestATerminalSessionWithdrawalStatusWriteFailureIsRetried(t *testing.T) {
	s := pinnedSession(true)
	r := withdrawalReconciler(t, interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, cl client.Client, subResourceName string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			return errors.New("apiserver down")
		},
	}, s, pinnedTracerConfig(false, "ghcr.io/gma1k/podtrace:test"), pinnedJob(s, "n1", false))

	if _, err := sessMoreReconcile(t, r); err == nil {
		t.Fatal("a status write that failed after stopping the Jobs must be retried")
	}
}

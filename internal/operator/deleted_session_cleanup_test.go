package operator

import (
	"context"
	"errors"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

func childLabels(sessionName, sessionNS, uid string) map[string]string {
	l := reaperSessionLabels(sessionName, sessionNS)
	if uid != "" {
		l[LabelSessionUID] = uid
	}
	return l
}

func childJob(name, sessionName, uid string) *batchv1.Job {
	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "podtrace-system",
			Labels:            childLabels(sessionName, "default", uid),
			CreationTimestamp: metav1.Now(),
		},
		Status: batchv1.JobStatus{Active: 1},
	}
}

func exists(t *testing.T, c client.Client, obj client.Object) bool {
	t.Helper()
	err := c.Get(context.Background(), client.ObjectKeyFromObject(obj), obj)
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatalf("get %T: %v", obj, err)
	}
	return err == nil
}

func deleteRecorder(policies map[string]metav1.DeletionPropagation) interceptor.Funcs {
	return interceptor.Funcs{
		Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			do := &client.DeleteOptions{}
			do.ApplyOptions(opts)
			if do.PropagationPolicy != nil {
				policies[obj.GetName()] = *do.PropagationPolicy
			} else {
				policies[obj.GetName()] = ""
			}
			return cl.Delete(ctx, obj, opts...)
		},
	}
}

func TestTheReaperDeletesAnOrphanJobTogetherWithItsPods(t *testing.T) {
	scheme := newOperatorScheme(t)
	job := childJob("podtrace-gone-n1", "gone", "")
	job.CreationTimestamp = metav1.NewTime(time.Now().Add(-time.Hour))
	policies := map[string]metav1.DeletionPropagation{}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(job).WithInterceptorFuncs(deleteRecorder(policies)).Build()

	if _, err := reapOrphanSessionChildren(context.Background(), c, time.Now(), defaultReaperGrace); err != nil {
		t.Fatalf("reap: %v", err)
	}
	if got, ok := policies[job.Name]; !ok || got != metav1.DeletePropagationBackground {
		t.Errorf("Job deleted with propagation %q; the batch/v1 default orphans its still-tracing pod", got)
	}
}

func deletedSessionReconciler(t *testing.T, cached, live []client.Object, funcs interceptor.Funcs) (*PodTraceSessionReconciler, client.Client) {
	t.Helper()
	scheme := newOperatorScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cached...).WithInterceptorFuncs(funcs).Build()
	reader := fake.NewClientBuilder().WithScheme(scheme).WithObjects(live...).Build()
	return &PodTraceSessionReconciler{Client: c, APIReader: reader, Scheme: scheme, SystemNamespace: "podtrace-system"}, c
}

func reconcileDeleted(t *testing.T, r *PodTraceSessionReconciler) error {
	t.Helper()
	_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "default", Name: "s"}})
	return err
}

func TestASessionDeletedWithoutItsFinalizerStopsItsJobsAtOnce(t *testing.T) {
	job := childJob("podtrace-s-n1", "s", "uid-s")
	staging := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name: "staging-s", Namespace: "podtrace-system",
		Labels: childLabels("s", "default", "uid-s"), CreationTimestamp: metav1.Now(),
	}}
	report := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name: "report", Namespace: "default",
		Labels: func() map[string]string {
			l := childLabels("s", "default", "uid-s")
			l[labelReportKind] = reportKindValue
			return l
		}(),
	}}
	neighbour := childJob("podtrace-other-n1", "other", "uid-other")
	neighbourSession := &podtracev1alpha1.PodTraceSession{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "default", UID: "uid-other"}}
	policies := map[string]metav1.DeletionPropagation{}
	r, c := deletedSessionReconciler(t,
		[]client.Object{job, staging, report, neighbour, neighbourSession},
		[]client.Object{neighbourSession},
		deleteRecorder(policies))

	if err := reconcileDeleted(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if exists(t, c, job) {
		t.Error("the Job of a session deleted without its finalizer kept running until the reaper's grace ran out")
	}
	if policies[job.Name] != metav1.DeletePropagationBackground {
		t.Errorf("Job deleted with propagation %q, want Background", policies[job.Name])
	}
	if exists(t, c, staging) {
		t.Error("the session's staging Secret was left behind")
	}
	if !exists(t, c, report) {
		t.Error("the tenant's report was deleted with the session's children")
	}
	if !exists(t, c, neighbour) {
		t.Error("another session's Job was deleted")
	}
}

func TestACacheThatMissedARecreatedSessionKeepsItsChildren(t *testing.T) {
	job := childJob("podtrace-s-n1", "s", "uid-new")
	recreated := &podtracev1alpha1.PodTraceSession{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "default", UID: "uid-new"}}
	r, c := deletedSessionReconciler(t, []client.Object{job}, []client.Object{recreated}, interceptor.Funcs{})

	if err := reconcileDeleted(t, r); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if !exists(t, c, job) {
		t.Error("a stale cache NotFound deleted the Job of the session recreated under the same name")
	}
}

func TestARecreatedSessionLosesOnlyItsPredecessorsChildren(t *testing.T) {
	oldJob := childJob("podtrace-old-n1", "s", "uid-old")
	newJob := childJob("podtrace-new-n1", "s", "uid-new")
	recreated := &podtracev1alpha1.PodTraceSession{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "default", UID: "uid-new"}}
	scheme := newOperatorScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(oldJob, newJob, recreated).Build()

	n, err := reapChildrenOfDeletedSession(context.Background(), c, c, types.NamespacedName{Namespace: "default", Name: "s"})
	if err != nil {
		t.Fatalf("reap: %v", err)
	}
	if n != 1 || exists(t, c, oldJob) {
		t.Errorf("reaped %d; the predecessor's Job must go", n)
	}
	if !exists(t, c, newJob) {
		t.Error("the current session's Job was deleted")
	}
}

func TestADeletedSessionCleanupFailureIsRetried(t *testing.T) {
	r, _ := deletedSessionReconciler(t, nil, nil, interceptor.Funcs{
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*batchv1.JobList); ok {
				return errors.New("apiserver down")
			}
			return cl.List(ctx, list, opts...)
		},
	})

	if err := reconcileDeleted(t, r); err == nil {
		t.Fatal("a failed cleanup must be returned so the request is retried")
	}
}

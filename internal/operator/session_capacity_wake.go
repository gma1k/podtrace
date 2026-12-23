package operator

import (
	"context"

	batchv1 "k8s.io/api/batch/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

// The Degraded reasons of a session waiting for a capacity slot.
const (
	reasonNodeCapacity      = "NodeCapacity"
	reasonNamespaceCapacity = "NamespaceCapacity"
)

func isSessionJob(obj client.Object) bool {
	labels := obj.GetLabels()
	return labels[LabelManagedBy] == ManagedByValue && labels[LabelComponent] == ComponentSession
}

// sessionSlotFreedPredicate passes the session Job events that can free a
// capacity slot: a Job that stops running, and a Job that is deleted.
func sessionSlotFreedPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			before, okBefore := e.ObjectOld.(*batchv1.Job)
			after, okAfter := e.ObjectNew.(*batchv1.Job)
			return okBefore && okAfter && isSessionJob(after) && sessionJobRunning(before) && !sessionJobRunning(after)
		},
		DeleteFunc:  func(e event.DeleteEvent) bool { return isSessionJob(e.Object) },
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

// heldSessionsForFreedSlot requeues every session waiting for a capacity
// slot, so it starts as soon as one frees instead of at its next resync.
func (r *PodTraceSessionReconciler) heldSessionsForFreedSlot(ctx context.Context, _ client.Object) []reconcile.Request {
	var list podtracev1alpha1.PodTraceSessionList
	if err := r.List(ctx, &list); err != nil {
		return nil
	}
	var out []reconcile.Request
	for i := range list.Items {
		if sessionHeldForCapacity(&list.Items[i]) {
			out = append(out, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
	}
	return out
}

func sessionHeldForCapacity(s *podtracev1alpha1.PodTraceSession) bool {
	if isTerminal(s.Status.State) || len(s.Status.Jobs) > 0 {
		return false
	}
	cond := meta.FindStatusCondition(s.Status.Conditions, ConditionDegraded)
	return cond != nil && cond.Status == metav1.ConditionTrue &&
		(cond.Reason == reasonNodeCapacity || cond.Reason == reasonNamespaceCapacity)
}

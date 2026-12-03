package kubernetes

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func eventAbout(name string, ref corev1.ObjectReference) *corev1.Event {
	return &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Name: name, Namespace: "shop", UID: types.UID(name)},
		InvolvedObject: ref,
		Reason:         "Reason-" + name,
	}
}

func TestOnlyEventsAboutThePodItselfAreCorrelated(t *testing.T) {
	ec := NewEventsCorrelator(nil, "api-0", "shop").ForPodUID("uid-now")
	for _, e := range []*corev1.Event{
		eventAbout("pod", corev1.ObjectReference{Kind: "Pod", Namespace: "shop", Name: "api-0", UID: "uid-now"}),
		eventAbout("service", corev1.ObjectReference{Kind: "Service", Namespace: "shop", Name: "api-0"}),
		eventAbout("pvc", corev1.ObjectReference{Kind: "PersistentVolumeClaim", Namespace: "shop", Name: "api-0"}),
		eventAbout("earlier-pod", corev1.ObjectReference{Kind: "Pod", Namespace: "shop", Name: "api-0", UID: "uid-before"}),
		eventAbout("other-namespace", corev1.ObjectReference{Kind: "Pod", Namespace: "other", Name: "api-0", UID: "uid-now"}),
		eventAbout("other-pod", corev1.ObjectReference{Kind: "Pod", Namespace: "shop", Name: "api-1", UID: "uid-now"}),
		eventAbout("no-uid", corev1.ObjectReference{Kind: "Pod", Namespace: "shop", Name: "api-0"}),
	} {
		ec.addEvent(e)
	}
	got := map[string]bool{}
	for _, e := range ec.GetEvents() {
		got[e.Reason] = true
	}
	if len(got) != 2 || !got["Reason-pod"] || !got["Reason-no-uid"] {
		t.Fatalf("correlated %v, want only the pod's own events", got)
	}
}

func TestWithoutAUIDEveryIncarnationOfThePodIsCorrelated(t *testing.T) {
	ec := NewEventsCorrelator(nil, "api-0", "shop")
	ec.addEvent(eventAbout("a", corev1.ObjectReference{Kind: "Pod", Name: "api-0", UID: "one"}))
	ec.addEvent(eventAbout("b", corev1.ObjectReference{Kind: "Pod", Name: "api-0", UID: "two"}))
	ec.addEvent(eventAbout("c", corev1.ObjectReference{Kind: "Service", Name: "api-0"}))
	if n := len(ec.GetEvents()); n != 2 {
		t.Fatalf("correlated %d events, want the 2 pod events", n)
	}
}

func TestTheEventWatchSelectsThePodByKindAndUID(t *testing.T) {
	cases := []struct {
		uid  types.UID
		want string
	}{
		{"", "involvedObject.kind=Pod,involvedObject.name=api-0"},
		{"uid-now", "involvedObject.kind=Pod,involvedObject.name=api-0,involvedObject.uid=uid-now"},
	}
	for _, c := range cases {
		cs := fake.NewSimpleClientset()
		var selector string
		cs.PrependWatchReactor("events", func(action k8stesting.Action) (bool, watch.Interface, error) {
			selector = action.(k8stesting.WatchActionImpl).GetWatchRestrictions().Fields.String()
			return true, watch.NewFake(), nil
		})
		ec := NewEventsCorrelator(cs, "api-0", "shop").ForPodUID(c.uid)
		ctx, cancel := context.WithCancel(context.Background())
		if err := ec.Start(ctx); err != nil {
			t.Fatal(err)
		}
		cancel()
		ec.Stop()
		if selector != c.want {
			t.Errorf("uid %q: field selector %q, want %q", c.uid, selector, c.want)
		}
	}
}

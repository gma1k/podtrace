package operator

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/gma1k/podtrace/internal/alerting"
)

func TestTheSecretCacheDropsAnnotations(t *testing.T) {
	in := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "creds",
			Namespace: "team-a",
			Labels:    map[string]string{LabelSessionName: "s", "padding": strings.Repeat("x", 63)},
			Annotations: map[string]string{
				"kubectl.kubernetes.io/last-applied-configuration": `{"data":{"token":"czNjcjN0"}}`,
				"padding": strings.Repeat("x", 256*1024),
			},
		},
		Data: map[string][]byte{"token": []byte("s3cr3t")},
	}

	out, err := stripSecretData(in)
	if err != nil {
		t.Fatalf("stripSecretData: %v", err)
	}
	s := out.(*corev1.Secret)
	if s.Annotations != nil {
		t.Errorf("annotations kept in the cluster-wide Secret cache: %d of them, one holding the data in clear text", len(s.Annotations))
	}
	if s.Labels[LabelSessionName] != "s" {
		t.Error("podtrace labels must stay for label-scoped lists")
	}
	if _, kept := s.Labels["padding"]; kept {
		t.Error("a label the operator never reads was cached")
	}
}

func issueAlertEvent() *corev1.Event {
	ev := podtraceAlertEvent("prod", "checkout-1")
	ev.UID = "uid-ev"
	ev.ResourceVersion = "42"
	ev.Annotations[alerting.AnnotationAlertSource] = alerting.AlertSourceIssue
	ev.Annotations[alerting.AnnotationIssueID] = "unknown-issue"
	ev.Annotations["unrelated"] = strings.Repeat("y", 64*1024)
	ev.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "podtrace-agent"}}
	ev.Message = "  connection pool exhausted  "
	ev.LastTimestamp = metav1.NewTime(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	ev.Source.Host = "node-1"
	ev.InvolvedObject.FieldPath = "spec.containers{app}"
	return ev
}

func TestACachedAlertEventStillParsesTheSame(t *testing.T) {
	ev := issueAlertEvent()
	want, ok := parseAlertEvent(ev)
	if !ok {
		t.Fatal("fixture must be a parseable alert")
	}

	out, err := stripAlertEvent(ev.DeepCopy())
	if err != nil {
		t.Fatalf("stripAlertEvent: %v", err)
	}
	stripped := out.(*corev1.Event)
	got, ok := parseAlertEvent(stripped)
	if !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("parsed from the cache %+v (ok=%v), want %+v", got, ok, want)
	}
	if stripped.UID != ev.UID || stripped.ResourceVersion != ev.ResourceVersion {
		t.Error("the Event's identity must stay for dedup and watches")
	}
	if _, kept := stripped.Annotations["unrelated"]; kept {
		t.Error("an annotation the trigger never reads was cached")
	}
	if stripped.ManagedFields != nil {
		t.Error("managedFields were cached")
	}
}

func TestACachedAlertEventMessageIsCutToWhatASessionTakes(t *testing.T) {
	ev := issueAlertEvent()
	ev.Message = strings.Repeat("é", 4096)

	out, _ := stripAlertEvent(ev)
	if got := len(out.(*corev1.Event).Message); got > maxTriggerReasonBytes {
		t.Errorf("cached message is %d bytes, want at most %d", got, maxTriggerReasonBytes)
	}
}

func TestAnOversizedAlertAnnotationIsDroppedNotCut(t *testing.T) {
	ev := issueAlertEvent()
	ev.Annotations[alerting.AnnotationAlertSeverity] = "critical" + strings.Repeat(" ", maxAlertAnnotationBytes)

	out, _ := stripAlertEvent(ev)
	if _, kept := out.(*corev1.Event).Annotations[alerting.AnnotationAlertSeverity]; kept {
		t.Error("an oversized annotation was kept, or cut into a value that might match")
	}
}

func TestAnAlertEventWithoutTriggerAnnotationsCachesNone(t *testing.T) {
	ev := podtraceAlertEvent("prod", "checkout-1")
	ev.Annotations = map[string]string{"unrelated": "x"}

	out, _ := stripAlertEvent(ev)
	if got := out.(*corev1.Event).Annotations; got != nil {
		t.Errorf("annotations = %v, want none", got)
	}
}

func TestStripAlertEventPassesThroughOtherObjects(t *testing.T) {
	pod := &corev1.Pod{}
	if out, err := stripAlertEvent(pod); err != nil || out != any(pod) {
		t.Errorf("got %v, %v; a non-Event must pass through", out, err)
	}
}

func TestTheManagerTrimsCachedAlertEvents(t *testing.T) {
	opts := DefaultOptions()
	opts.WebhookCertDir = ""
	got := managerOptions(opts, newOperatorScheme(t), http.NotFoundHandler())

	for obj, byObject := range got.Cache.ByObject {
		if _, ok := obj.(*corev1.Event); !ok {
			continue
		}
		if byObject.Field == nil || byObject.Transform == nil {
			t.Fatalf("Event cache = %+v, want the reason filter and a trimming transform", byObject)
		}
		out, err := byObject.Transform(issueAlertEvent())
		if err != nil || out.(*corev1.Event).Annotations["unrelated"] != "" {
			t.Errorf("the Event cache transform kept an annotation the trigger never reads (err=%v)", err)
		}
		return
	}
	t.Fatal("no cache entry for Events")
}

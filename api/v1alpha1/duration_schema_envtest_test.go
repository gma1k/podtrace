//go:build envtest
// +build envtest

package v1alpha1_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

const durationNamespace = "duration-schema"

func durationSession(name, duration string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion("podtrace.io/v1alpha1")
	u.SetKind("PodTraceSession")
	u.SetName(name)
	u.SetNamespace(durationNamespace)
	u.Object["spec"] = map[string]any{
		"selector":    map[string]any{"matchLabels": map[string]any{"app": "api"}},
		"duration":    duration,
		"exporterRef": map[string]any{"name": "collector"},
	}
	return u
}

func durationSchedule(name, templateDuration, cooldown string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion("podtrace.io/v1alpha1")
	u.SetKind("PodTraceSchedule")
	u.SetName(name)
	u.SetNamespace(durationNamespace)
	u.Object["spec"] = map[string]any{
		"trigger": map[string]any{
			"sources":  []any{map[string]any{"kind": "OOMKill"}},
			"cooldown": cooldown,
		},
		"sessionTemplate": map[string]any{
			"spec": map[string]any{
				"selector":    map[string]any{"matchLabels": map[string]any{"app": "api"}},
				"duration":    templateDuration,
				"exporterRef": map[string]any{"name": "collector"},
			},
		},
	}
	return u
}

func durationTracerConfig(name string, set func(spec map[string]any, value string), value string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion("podtrace.io/v1alpha1")
	u.SetKind("TracerConfig")
	u.SetName(name)
	spec := map[string]any{"image": "ghcr.io/gma1k/podtrace:test"}
	set(spec, value)
	u.Object["spec"] = spec
	return u
}

func objectName(prefix, value string) string {
	r := strings.NewReplacer(".", "d", "+", "p", " ", "s", "µ", "u", "μ", "u", "-", "n")
	return strings.ToLower(fmt.Sprintf("%s-%s", prefix, r.Replace(value)))
}

func TestEnvtest_EveryDurationFieldRefusesWhatGoCannotDecode(t *testing.T) {
	h := setupEnvtest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: durationNamespace}}
	if err := h.client.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create namespace: %v", err)
	}

	tracerFields := map[string]func(map[string]any, string){
		"status": func(s map[string]any, v string) {
			s["agent"] = map[string]any{"statusReportInterval": v}
		},
		"inspect": func(s map[string]any, v string) {
			s["agent"] = map[string]any{"metrics": map[string]any{"inspections": map[string]any{"interval": v, "holdTime": v,
				"thresholds": map[string]any{"meanLatency": v, "acquireMean": v, "cpuBlockedMean": v, "lockWaitMean": v}}}}
		},
		"session": func(s map[string]any, v string) {
			s["session"] = map[string]any{"activeDeadlineOffset": v, "maxDuration": v}
		},
	}

	builders := map[string]func(name, value string) *unstructured.Unstructured{
		"session":  func(name, v string) *unstructured.Unstructured { return durationSession(name, v) },
		"template": func(name, v string) *unstructured.Unstructured { return durationSchedule(name, v, "1m") },
		"cooldown": func(name, v string) *unstructured.Unstructured { return durationSchedule(name, "5m", v) },
	}
	for field, set := range tracerFields {
		builders["tc"+field] = func(name, v string) *unstructured.Unstructured {
			return durationTracerConfig(name, set, v)
		}
	}

	bad := []string{"forever", "1 day", "x", "-30s", "5", "1d", "9999999999h"}
	good := []string{"5m", "1h30m", "90s", "0", "1.5µs", "2μs", ".5s", "+10s", "2562047h", "1500ns"}

	for kind, build := range builders {
		for _, value := range bad {
			t.Run("reject/"+kind+"/"+value, func(t *testing.T) {
				err := h.client.Create(ctx, build(objectName("bad-"+kind, value), value))
				if err == nil {
					t.Fatalf("the API server stored %q, which time.ParseDuration refuses; every typed "+
						"informer of this kind would then fail its LIST until an admin deleted it", value)
				}
				if !apierrors.IsInvalid(err) {
					t.Errorf("%q was refused with %v, want a schema validation error", value, err)
				}
			})
		}
		for _, value := range good {
			t.Run("accept/"+kind+"/"+value, func(t *testing.T) {
				if err := h.client.Create(ctx, build(objectName("ok-"+kind, value), value)); err != nil {
					t.Errorf("%q was refused: %v", value, err)
				}
			})
		}
	}

	t.Run("typed list decodes", func(t *testing.T) {
		var sessions podtracev1alpha1.PodTraceSessionList
		if err := h.client.List(ctx, &sessions, client.InNamespace(durationNamespace)); err != nil {
			t.Fatalf("typed LIST of PodTraceSession failed: %v", err)
		}
		if len(sessions.Items) != len(good) {
			t.Errorf("listed %d sessions, want %d", len(sessions.Items), len(good))
		}
		var schedules podtracev1alpha1.PodTraceScheduleList
		if err := h.client.List(ctx, &schedules, client.InNamespace(durationNamespace)); err != nil {
			t.Fatalf("typed LIST of PodTraceSchedule failed: %v", err)
		}
		var configs podtracev1alpha1.TracerConfigList
		if err := h.client.List(ctx, &configs); err != nil {
			t.Fatalf("typed LIST of TracerConfig failed: %v", err)
		}
	})

	t.Run("operator round trip", func(t *testing.T) {
		var schedule podtracev1alpha1.PodTraceSchedule
		if err := h.client.Get(ctx, client.ObjectKey{Namespace: durationNamespace, Name: objectName("ok-template", "1500ns")}, &schedule); err != nil {
			t.Fatalf("get schedule: %v", err)
		}
		fired := &podtracev1alpha1.PodTraceSession{
			ObjectMeta: metav1.ObjectMeta{Name: "fired-from-template", Namespace: durationNamespace},
			Spec:       schedule.Spec.SessionTemplate.Spec,
		}
		if err := h.client.Create(ctx, fired); err != nil {
			t.Fatalf("a session built from a stored template (duration re-encoded as %q) was refused: %v",
				schedule.Spec.SessionTemplate.Spec.Duration.String(), err)
		}
	})
}

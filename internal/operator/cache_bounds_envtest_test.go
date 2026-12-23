//go:build envtest
// +build envtest

package operator

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	crconfig "sigs.k8s.io/controller-runtime/pkg/config"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
	"github.com/gma1k/podtrace/internal/alerting"
)

func startedProductionCacheManager(t *testing.T) ctrl.Manager {
	t.Helper()
	setupSharedEnvtest(t)
	if testEnv == nil || testEnv.Config == nil {
		t.SkipNow()
	}
	opts := DefaultOptions()
	opts.WebhookCertDir = ""
	opts.LeaderElection = false
	managerOpts := managerOptions(opts, testScheme, http.NotFoundHandler())
	managerOpts.Metrics.BindAddress = "0"
	managerOpts.HealthProbeBindAddress = "0"
	skipNameValidation := true
	managerOpts.Controller = crconfig.Controller{SkipNameValidation: &skipNameValidation}
	mgr, err := ctrl.NewManager(testEnv.Config, managerOpts)
	if err != nil {
		t.Fatalf("build manager: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("manager stopped with %v", err)
		}
	})
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatal("cache did not sync")
	}
	return mgr
}

func eventuallyCached(t *testing.T, mgr ctrl.Manager, key client.ObjectKey, obj client.Object) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := mgr.GetCache().Get(context.Background(), key, obj)
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never reached the cache: %v", key, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestEnvtestTheOperatorCachesNoSecretAnnotations(t *testing.T) {
	mgr := startedProductionCacheManager(t)
	ns := freshNamespace(t)
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: "applied", Namespace: ns,
			Labels: map[string]string{"app": "billing", LabelSessionName: "s"},
			Annotations: map[string]string{
				"kubectl.kubernetes.io/last-applied-configuration": `{"data":{"token":"czNjcjN0"}}`,
			},
		},
		Data: map[string][]byte{"token": []byte("s3cr3t")},
	}
	if err := testClient.Create(context.Background(), secret); err != nil {
		t.Fatalf("create Secret: %v", err)
	}

	var cached corev1.Secret
	eventuallyCached(t, mgr, client.ObjectKeyFromObject(secret), &cached)
	if cached.Annotations != nil || cached.Data != nil {
		t.Errorf("cached Secret keeps annotations %v and data %v", cached.Annotations, cached.Data)
	}
	if cached.Labels[LabelSessionName] != "s" {
		t.Error("cached Secret lost its podtrace labels")
	}
	if _, kept := cached.Labels["app"]; kept {
		t.Error("cached Secret keeps a label the operator never reads")
	}
}

func TestEnvtestTheOperatorCachesOnlyWhatAnAlertTriggerReads(t *testing.T) {
	mgr := startedProductionCacheManager(t)
	ns := freshNamespace(t)
	ev := podtraceAlertEvent(ns, "checkout-1")
	ev.Annotations[alerting.AnnotationAlertSource] = alerting.AlertSourceIssue
	ev.Annotations["padding"] = strings.Repeat("x", 128*1024)
	ev.Message = strings.Repeat("m", 8*1024)
	if err := testClient.Create(context.Background(), ev); err != nil {
		t.Fatalf("create Event: %v", err)
	}

	var cached corev1.Event
	eventuallyCached(t, mgr, client.ObjectKeyFromObject(ev), &cached)
	if _, kept := cached.Annotations["padding"]; kept {
		t.Error("an annotation the trigger never reads was cached")
	}
	if len(cached.Message) > maxTriggerReasonBytes {
		t.Errorf("cached message is %d bytes, want at most %d", len(cached.Message), maxTriggerReasonBytes)
	}
	if parsed, ok := parseAlertEvent(&cached); !ok || parsed.PodName != "checkout-1" || parsed.Kind != podtracev1alpha1.TriggerSourceIssue {
		t.Errorf("cached Event parses to %+v (ok=%v)", parsed, ok)
	}
}

func TestEnvtestTracerConfigSessionFieldsRoundTripAndAreValidated(t *testing.T) {
	_, c, ns := setupSharedEnvtest(t)
	tc := &podtracev1alpha1.TracerConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "bounds-" + ns},
		Spec: podtracev1alpha1.TracerConfigSpec{
			Image:        "ghcr.io/gma1k/podtrace:test",
			NodeSelector: map[string]string{"pool": "session-bounds"},
			Session: podtracev1alpha1.SessionRuntimeSpec{
				PriorityClassName:             "podtrace-session",
				MaxActiveSessionsPerNamespace: 2,
			},
		},
	}
	if err := c.Create(context.Background(), tc); err != nil {
		t.Fatalf("create TracerConfig: %v", err)
	}
	t.Cleanup(func() { _ = c.Delete(context.Background(), tc) })
	var got podtracev1alpha1.TracerConfig
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(tc), &got); err != nil {
		t.Fatal(err)
	}
	if got.Spec.Session.PriorityClassName != "podtrace-session" || got.Spec.Session.MaxActiveSessionsPerNamespace != 2 {
		t.Errorf("session fields did not round-trip: %+v", got.Spec.Session)
	}

	negative := tc.DeepCopy()
	negative.ResourceVersion = ""
	negative.Name = tc.Name + "-neg"
	negative.Spec.Session.MaxActiveSessionsPerNamespace = -1
	if err := c.Create(context.Background(), negative); err == nil {
		_ = c.Delete(context.Background(), negative)
		t.Error("a negative maxActiveSessionsPerNamespace was accepted")
	}
}

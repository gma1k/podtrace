//go:build envtest
// +build envtest

package agent

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/gma1k/podtrace/pkg/tracer"
)

func TestAnAgentThatSeesNoPodTracePublishesItsEmptyRuleSetAtStartup(t *testing.T) {
	scheme, c := setupSharedEnvtest(t)
	empty := freshNamespace(t, c)
	skip := true
	mgr, err := ctrl.NewManager(testEnv.Config, ctrl.Options{
		Scheme:     scheme,
		Cache:      cache.Options{DefaultNamespaces: map[string]cache.Config{empty: {}}},
		Metrics:    metricsserver.Options{BindAddress: "0"},
		Controller: config.Controller{SkipNameValidation: &skip},
	})
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	router := NewRouter(nil)
	targets := make(chan tracer.TargetSet, 1)
	r := &AgentReconciler{
		Client:          mgr.GetClient(),
		NodeName:        "node-without-podtraces",
		SystemNamespace: empty,
		Router:          router,
		TargetsCh:       targets,
		ControllerName:  "agent-startup-publish",
		CgroupResolver:  func([]*corev1.Pod, string) (map[uint64]struct{}, error) { return nil, nil },
	}
	if err := r.SetupWithManager(mgr); err != nil {
		t.Fatalf("setup: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()

	select {
	case <-router.PublishedSignal():
	case err := <-done:
		t.Fatalf("manager exited before publishing: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("no rule set was published: a node with no PodTrace never reconciled, so it would never turn ready")
	}
	select {
	case set := <-targets:
		if len(set) != 0 {
			t.Fatalf("an empty node sent %d targets", len(set))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the startup rebuild sent no target set for the engine to apply")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("manager: %v", err)
	}
}

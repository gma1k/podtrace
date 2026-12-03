package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/kubernetes"
	"github.com/gma1k/podtrace/internal/kubernetes/nodespawn"
)

func noCredentialsResolver() (kubernetes.PodResolverInterface, error) {
	return nil, errors.New("invalid configuration: no configuration has been provided")
}

func TestASpawnChildWithoutCredentialsStillTracesItsPreResolvedTargets(t *testing.T) {
	saveRunPodtraceGlobals(t)
	resetRunPodtraceGlobals()
	t.Setenv(nodespawn.EnvNodeLocalSentinel, "1")
	resolverFactory = noCredentialsResolver
	preresolvedPods = []string{
		"ns/pod/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789/main",
	}

	err := runPodtraceUntilDone(t, cmdWithNamespaceChanged())
	if err == nil || !strings.Contains(err.Error(), "no pre-resolved targets resolvable on this node") {
		t.Fatalf("the child stopped before resolving its targets: %v", err)
	}
}

func TestPodResolverForRun(t *testing.T) {
	saveRunPodtraceGlobals(t)
	resetRunPodtraceGlobals()

	resolverFactory = noCredentialsResolver
	if _, err := podResolverForRun(); err == nil || !strings.Contains(err.Error(), "failed to create pod resolver") {
		t.Errorf("a workstation without credentials must fail, got %v", err)
	}

	t.Setenv(nodespawn.EnvNodeLocalSentinel, "1")
	if _, err := podResolverForRun(); err == nil {
		t.Error("a spawn child without pre-resolved targets needs the API and must fail")
	}

	preresolvedPods = []string{"ns/pod/abc/main"}
	resolver, err := podResolverForRun()
	if err != nil || resolver != nil {
		t.Errorf("got %v, %v; want a nil resolver and no error", resolver, err)
	}

	working := &mockPodResolver{}
	resolverFactory = func() (kubernetes.PodResolverInterface, error) { return working, nil }
	if resolver, err := podResolverForRun(); err != nil || resolver != working {
		t.Errorf("got %v, %v; want the factory's resolver", resolver, err)
	}
}

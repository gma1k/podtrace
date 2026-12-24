package tracer_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gma1k/podtrace/pkg/tracer"
)

type appliedObserver struct {
	applied atomic.Int64
}

func (o *appliedObserver) OnCgroupsAttached(int) {}
func (o *appliedObserver) OnCgroupsDetached(int) {}
func (o *appliedObserver) OnTargetsApplied()     { o.applied.Add(1) }

func runWithTargets(t *testing.T, backend *mockBackend, obs tracer.EngineObserver, sets ...tracer.TargetSet) func() {
	t.Helper()
	eng, err := tracer.NewEngine(backend, []tracer.Exporter{&recordingExporter{name: "x"}}, tracer.Config{Observer: obs})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	targets := make(chan tracer.TargetSet, len(sets))
	for _, s := range sets {
		targets <- s
	}
	done := make(chan error, 1)
	go func() { done <- eng.Run(ctx, targets) }()
	return func() {
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Run: %v", err)
		}
	}
}

func TestTheEngineReportsEveryTargetSetItFinishedWith(t *testing.T) {
	obs := &appliedObserver{}
	stop := runWithTargets(t, &mockBackend{}, obs,
		tracer.TargetSet{},
		tracer.TargetSet{{CgroupPath: "/a", ContainerID: "c1"}},
		tracer.TargetSet{{CgroupPath: "/a", ContainerID: "c1"}},
	)
	defer stop()
	waitUntil(t, 2*time.Second, func() bool { return obs.applied.Load() == 3 })
}

func TestTheEngineReportsATargetSetTheBackendRefused(t *testing.T) {
	obs := &appliedObserver{}
	stop := runWithTargets(t, &mockBackend{setCgroupsErr: errors.New("attach broken")}, obs,
		tracer.TargetSet{{CgroupPath: "/a", ContainerID: "c1"}},
	)
	defer stop()
	waitUntil(t, 2*time.Second, func() bool { return obs.applied.Load() == 1 })
}

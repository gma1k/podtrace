package agent

import (
	"context"
	"sync"

	"github.com/go-logr/logr"
)

// readinessEngineObserver is the engine observer the agent runs with: the
// metrics observer, plus a signal closed once the engine has acted on its
// first TargetSet.
type readinessEngineObserver struct {
	*metricsEngineObserver

	once    sync.Once
	applied chan struct{}
}

func newReadinessEngineObserver(metrics *metricsEngineObserver) *readinessEngineObserver {
	return &readinessEngineObserver{metricsEngineObserver: metrics, applied: make(chan struct{})}
}

func (o *readinessEngineObserver) OnTargetsApplied() {
	o.once.Do(func() { close(o.applied) })
}

// awaitRouting waits until the first rule set is published and the engine
// has acted on the first TargetSet, the point from which events are routed
// to every CR the agent knows.
func awaitRouting(ctx context.Context, published, applied <-chan struct{}) bool {
	for _, signal := range []<-chan struct{}{published, applied} {
		select {
		case <-signal:
		case <-ctx.Done():
			return false
		}
	}
	return true
}

// markReadyOnceRouting flips /readyz once the agent routes events, or leaves
// it unready if ctx ends first.
func markReadyOnceRouting(ctx context.Context, published, applied <-chan struct{}, probe *ProbeServer, logger logr.Logger) {
	if !awaitRouting(ctx, published, applied) {
		return
	}
	probe.MarkReady()
	logger.Info("agent ready")
}

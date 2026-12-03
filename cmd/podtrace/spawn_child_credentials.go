package main

import (
	"fmt"
	"os"

	"go.uber.org/zap"

	"github.com/gma1k/podtrace/internal/kubernetes"
	"github.com/gma1k/podtrace/internal/kubernetes/nodespawn"
	"github.com/gma1k/podtrace/internal/logger"
)

// podResolverForRun builds the cluster client for this run. A spawn pod
// without a named ServiceAccount mounts no token, so it has no cluster
// credentials at all.
func podResolverForRun() (kubernetes.PodResolverInterface, error) {
	resolver, err := resolverFactory()
	if err == nil {
		return resolver, nil
	}
	if os.Getenv(nodespawn.EnvNodeLocalSentinel) == "1" && len(preresolvedPods) > 0 {
		logger.Debug("Spawn pod runs without Kubernetes credentials, so pod and service names on traced connections "+
			"are off inside it; tracing and the report are unaffected. Pass --service-account to give it an identity",
			zap.Error(err))
		return nil, nil
	}
	return nil, fmt.Errorf("failed to create pod resolver: %w", err)
}

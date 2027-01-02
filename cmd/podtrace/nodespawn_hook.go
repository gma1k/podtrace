package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/cli-runtime/pkg/genericiooptions"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/gma1k/podtrace/internal/config"
	pkgkube "github.com/gma1k/podtrace/internal/kubernetes"
	"github.com/gma1k/podtrace/internal/kubernetes/nodespawn"
	"github.com/gma1k/podtrace/internal/logger"
	"go.uber.org/zap"
)

// spawnControlFlags are stripped when reconstructing the child argv; they only
// make sense on the workstation.
var spawnControlFlags = map[string]struct{}{
	"tracing-splunk-token": {},
	"local":                {},
	"image":                {},
	"spawn-namespace":      {},
	"service-account":      {},
	"dynamic-spawn":        {},
	"keep-spawn-pod":       {},
	"namespace":            {},
	"namespaces":           {},
	"pods":                 {},
	"pod-selector":         {},
	"all-in-namespace":     {},
	"app":                  {},
	"label":                {},
	"all-namespaces":       {},
	"kubeconfig":           {},
	"context":              {},
	"btf-file":             {},
}

var credentialFlagEnv = map[string]string{
	"tracing-otlp-endpoint":   "PODTRACE_OTLP_ENDPOINT",
	"tracing-jaeger-endpoint": "PODTRACE_JAEGER_ENDPOINT",
	"tracing-splunk-endpoint": "PODTRACE_SPLUNK_ENDPOINT",
}

// secretForwardedEnv names the settings the CLI takes from its environment
// that may carry a secret: an API key, a token embedded in an endpoint URL,
// proxy credentials in a proxy URL, or redaction rules that spell out the
// values to hide.
var secretForwardedEnv = []string{
	"PODTRACE_OTLP_ENDPOINT",
	"PODTRACE_JAEGER_ENDPOINT",
	"PODTRACE_SPLUNK_ENDPOINT",
	"PODTRACE_DATADOG_ENDPOINT",
	"PODTRACE_DATADOG_API_KEY",
	"PODTRACE_ZIPKIN_ENDPOINT",
	"PODTRACE_EGRESS_HTTP_PROXY",
	"PODTRACE_EGRESS_HTTPS_PROXY",
	"PODTRACE_REDACT_CUSTOM_RULES",
}

// spawnHandledEnv names PODTRACE_* settings that reach the spawn pod by
// another route, or that only this CLI reads.
var spawnHandledEnv = map[string]struct{}{
	"PODTRACE_SPLUNK_TOKEN":     {},
	"PODTRACE_SPAWN_NAMESPACE":  {},
	"PODTRACE_SPAWN_SA":         {},
	"PODTRACE_IMAGE":            {},
	"PODTRACE_BTF_FILE":         {},
	"PODTRACE_PROC_BASE":        {},
	"PODTRACE_CGROUP_BASE":      {},
	"PODTRACE_NODE_LOCAL":       {},
	"PODTRACE_ATTACH_HANDSHAKE": {},
}

// unforwardedEnv returns the names of the PODTRACE_* settings set in
// environ that the spawn pod does not receive, sorted.
func unforwardedEnv(environ []string) []string {
	var out []string
	for _, kv := range environ {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || value == "" || !strings.HasPrefix(name, "PODTRACE_") {
			continue
		}
		if _, handled := spawnHandledEnv[name]; handled {
			continue
		}
		if nodespawn.ForwardsEnv(name) || slices.Contains(secretForwardedEnv, name) {
			continue
		}
		out = append(out, name)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// warnUnforwardedEnv names the settings the trace in the spawn pod will not
// see, so a knob set on the workstation is never dropped silently.
func warnUnforwardedEnv(environ []string) {
	if names := unforwardedEnv(environ); len(names) > 0 {
		logger.Warn("These settings are not passed to the spawned trace pod, so the trace runs without them; to apply them, run with --local on the target's node",
			zap.Strings("env", names))
	}
}

// credentialFlags returns the exporter endpoints, keys and redaction rules the spawn pod
// reads from its environment: the ones set in the CLI's environment, then
// the changed endpoint flags, which win over them.
func credentialFlags(cmd *cobra.Command) map[string]string {
	out := map[string]string{}
	for _, name := range secretForwardedEnv {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			out[name] = v
		}
	}
	cmd.Flags().Visit(func(f *pflag.Flag) {
		envName, ok := credentialFlagEnv[f.Name]
		if ok && strings.TrimSpace(f.Value.String()) != "" {
			out[envName] = f.Value.String()
		}
	})
	return out
}

// maybeSpawnOnNode runs the spawn flow when appropriate. ctx aborts it;
// stop asks the spawned trace to finish and print its final report.
func maybeSpawnOnNode(ctx context.Context, stop <-chan struct{}, cmd *cobra.Command, resolver pkgkube.PodResolverInterface, selection pkgkube.TargetSelection) (handled bool, err error) {
	if os.Getenv(nodespawn.EnvNodeLocalSentinel) == "1" {
		return false, nil
	}
	if localMode {
		return false, nil
	}
	if ic, ok := resolver.(interface{ InCluster() bool }); ok && ic.InCluster() {
		return false, nil
	}

	clientset, restCfg, ok := clusterHandles(resolver)
	if !ok {
		return false, nil
	}

	if !selectionIsSpawnable(selection) {
		return false, nil
	}

	sa := spawnServiceAccount
	if sa == "" {
		sa = os.Getenv("PODTRACE_SPAWN_SA")
	}
	if err := checkSpawnOutputFlags(cmd, sa); err != nil {
		return true, err
	}
	btfFile, err := spawnBTFPath(spawnBTFFile)
	if err != nil {
		return true, err
	}

	image, warnDev := nodespawn.ResolveImage(nodespawn.ResolveImageOptions{
		Override: spawnImage,
		Version:  config.GetVersion(),
	})
	if warnDev {
		logger.Warn("Using fallback image tag :latest; pin a real version via --image or PODTRACE_IMAGE",
			zap.String("image", image))
	}

	ns := spawnNamespace
	if ns == "" {
		ns = os.Getenv("PODTRACE_SPAWN_NAMESPACE")
	}
	if ns == "" {
		ns = nodespawn.DefaultSpawnNamespace
		if err := nodespawn.EnsureSpawnNamespace(ctx, clientset, ns); err != nil {
			return true, err
		}
	}

	host := nodespawn.HostnameFromEnv()
	if _, err := nodespawn.ReapStale(ctx, clientset, ns, host); err != nil {
		logger.Debug("Reaper failed (non-fatal)", zap.Error(err))
	}

	preResolved, err := nodespawn.ResolveTargetNodes(ctx, clientset, selection)
	if err != nil {
		return true, err
	}
	if preResolved.Empty() {
		return true, fmt.Errorf("nodespawn: no scheduled target pods")
	}
	multiNode := len(preResolved.NodeNames) > 1

	metricsPassThrough := enableMetrics && !multiNode
	if enableMetrics && multiNode {
		logger.Warn("--metrics ignored: spawn covers multiple nodes; auto-port-forward only single-node spawns. Pass --local for workstation metrics.")
	}

	warnUnforwardedEnv(os.Environ())
	secretEnv := credentialFlags(cmd)
	build := newChildArgsBuilder(cmd, metricsPassThrough, secretEnv)
	streams := genericiooptions.IOStreams{In: os.Stdin, Out: os.Stdout, ErrOut: os.Stderr}

	var onRunning func(context.Context, *corev1.Pod) error
	if metricsPassThrough {
		onRunning = func(podCtx context.Context, pod *corev1.Pod) error {
			go func() {
				logger.Info("Forwarding metrics port",
					zap.String("local", fmt.Sprintf("127.0.0.1:%d", config.DefaultMetricsPort)),
					zap.String("pod", pod.Namespace+"/"+pod.Name))
				if err := nodespawn.StartPortForward(podCtx, restCfg, clientset, pod,
					config.DefaultMetricsPort, config.DefaultMetricsPort,
					io.Discard, io.Discard); err != nil && podCtx.Err() == nil {
					logger.Warn("Metrics port-forward exited", zap.Error(err))
				}
			}()
			return nil
		}
	}

	dynamic := dynamicSpawn
	if dynamic && diagnoseDuration != "" {
		logger.Warn("--dynamic-spawn ignored: incompatible with --diagnose (child pods would each restart the timer). Drop --diagnose or --dynamic-spawn.")
		dynamic = false
	}

	var allTargetPods []nodespawn.PodRef
	for _, refs := range preResolved.ByNode {
		allTargetPods = append(allTargetPods, refs...)
	}
	warnSpawnInTargetNamespace(ns, allTargetPods)
	eventsOut := streams.Out
	if exportFormat != "" {
		eventsOut = streams.ErrOut
	}
	finishEventCorrelation := startWorkstationEventCorrelation(ctx, clientset, allTargetPods, eventsOut)
	defer finishEventCorrelation()

	err = nodespawn.Run(ctx, nodespawn.RunOptions{
		Clientset:             clientset,
		RestConfig:            restCfg,
		Selection:             selection,
		Image:                 image,
		SpawnNamespace:        ns,
		BuildChildArgs:        build,
		SplunkToken:           config.SplunkToken,
		SecretEnv:             secretEnv,
		OwnerHost:             host,
		OwnerPID:              os.Getpid(),
		Streams:               streams,
		OnPodRunning:          onRunning,
		DynamicReSpawn:        dynamic,
		ServiceAccountName:    sa,
		KeepSpawnPodOnFailure: keepSpawnPodOnFailure,
		Stop:                  stop,
		BTFFile:               btfFile,
		ExportFormat:          exportFormat,
	})
	if err != nil {
		var exitErr *nodespawn.ExitError
		if errorsAs(err, &exitErr) {
			return true, exitErr
		}
		return true, err
	}
	return true, nil
}

// podLocalFileFlags name files the tracing process itself reads or writes.
var podLocalFileFlags = []struct{ name, reason string }{
	{"summary-file", "is written inside the spawned pod, which is deleted when the trace ends"},
	{"termination-message-path", "is written inside the spawned pod, which is deleted when the trace ends"},
	{"exporter-from-file", "is read inside the spawned pod, where the workstation's file does not exist"},
}

// checkSpawnOutputFlags refuses, before anything is traced, flags whose
// output the spawn pod cannot deliver: files that would be lost with the pod,
// and a --report-to upload from a pod that has no cluster credentials because
// no ServiceAccount was chosen.
func checkSpawnOutputFlags(cmd *cobra.Command, serviceAccount string) error {
	for _, f := range podLocalFileFlags {
		if cmd.Flags().Changed(f.name) {
			return fmt.Errorf("--%s %s; rerun with --local to trace from this machine, or use a PodTraceSession with spec.reportRef", f.name, f.reason)
		}
	}
	if f := cmd.Flags().Lookup("report-to"); f != nil && f.Value.String() != "" && serviceAccount == "" {
		return fmt.Errorf("--report-to %s is uploaded by the spawned pod, which has no cluster credentials without a ServiceAccount; name one that may write it with --service-account or PODTRACE_SPAWN_SA, or rerun with --local to upload with your kubeconfig", f.Value.String())
	}
	return nil
}

// clusterHandles pulls the kube clientset and rest.Config from the resolver.
func clusterHandles(resolver pkgkube.PodResolverInterface) (kubernetes.Interface, *rest.Config, bool) {
	cp, ok := resolver.(pkgkube.ClientsetProvider)
	if !ok {
		return nil, nil, false
	}
	rp, ok := resolver.(pkgkube.RestConfigProvider)
	if !ok {
		return nil, nil, false
	}
	return cp.GetClientset(), rp.GetRestConfig(), true
}

// selectionIsSpawnable is a guardrail: when the user invoked --version, --help,
// or one of the subcommands, we shouldn't try to spawn anything.
func selectionIsSpawnable(sel pkgkube.TargetSelection) bool {
	if len(sel.Pods) > 0 || sel.PodSelector != "" || sel.AllInNamespace {
		return true
	}
	return false
}

// newChildArgsBuilder returns a callback that reconstructs the argv for one
// spawned pod, walking the cobra flag set and emitting only flags the user
// actually changed (minus spawn-control flags) plus a fresh --pods list for
// the targets on this node.
func newChildArgsBuilder(cmd *cobra.Command, passMetrics bool, secretEnv map[string]string) func(string, []nodespawn.PodRef) []string {
	return func(_ string, pods []nodespawn.PodRef) []string {
		args := []string{}
		cmd.Flags().Visit(func(f *pflag.Flag) {
			if _, drop := spawnControlFlags[f.Name]; drop {
				return
			}
			if _, viaSecret := secretEnv[credentialFlagEnv[f.Name]]; viaSecret {
				return
			}
			if f.Name == "metrics" && !passMetrics {
				return
			}
			args = append(args, "--"+f.Name+"="+f.Value.String())
		})
		for _, p := range pods {
			for _, ref := range p.PreResolved() {
				args = append(args, "--preresolved-pod="+ref)
			}
		}
		return args
	}
}

// errorsAs is a minimal local helper to avoid importing "errors" twice in
// callsites that already import other things named errors.
func errorsAs(err error, target any) bool {
	type wrapped interface{ Unwrap() error }
	for err != nil {
		if t, ok := target.(**nodespawn.ExitError); ok {
			if e, ok := err.(*nodespawn.ExitError); ok {
				*t = e
				return true
			}
		}
		w, ok := err.(wrapped)
		if !ok {
			return false
		}
		err = w.Unwrap()
	}
	return false
}

var _ = fmt.Sprintf

// warnSpawnInTargetNamespace flags a spawn namespace that is also a traced
// namespace: whoever may exec into pods or read Secrets there can reach the
// node-privileged spawn pod and its exporter credentials.
func warnSpawnInTargetNamespace(spawnNamespace string, targets []nodespawn.PodRef) {
	if spawnSharesTargetNamespace(spawnNamespace, targets) {
		logger.Warn("Spawn pod runs in a traced namespace; anyone with pods/exec or secrets get there can reach a node-privileged pod and its credentials. Prefer a dedicated --spawn-namespace.",
			zap.String("namespace", spawnNamespace))
	}
}

func spawnSharesTargetNamespace(spawnNamespace string, targets []nodespawn.PodRef) bool {
	for _, t := range targets {
		if t.Namespace == spawnNamespace {
			return true
		}
	}
	return false
}

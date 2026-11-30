package operator

import (
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"

	podtracev1alpha1 "github.com/gma1k/podtrace/api/v1alpha1"
)

// Environment variable names the agent reads for the continuous metrics
// plane. Kept together so the mapping from CRD field to env var is
// readable in one place.
const (
	envMetricsEnabled           = "PODTRACE_WORKLOAD_METRICS"
	envMetricsExcludeNamespaces = "PODTRACE_WORKLOAD_METRICS_EXCLUDE_NAMESPACES"
	envMetricsSeriesBudget      = "PODTRACE_WORKLOAD_METRICS_SERIES_BUDGET"
	envMetricsNativeHistograms  = "PODTRACE_WORKLOAD_METRICS_NATIVE_HISTOGRAMS"
	envMetricsPodLabel          = "PODTRACE_WORKLOAD_METRICS_POD_LABEL"
	envMetricsProcessLabel      = "PODTRACE_WORKLOAD_METRICS_PROCESS_LABEL"
	envMetricsSemanticConv      = "PODTRACE_WORKLOAD_METRICS_SEMANTIC_CONVENTIONS"
	envMetricsKernelAggregation = "PODTRACE_WORKLOAD_METRICS_KERNEL_AGGREGATION"
	envMetricsFilesystem        = "PODTRACE_WORKLOAD_METRICS_FILESYSTEM"
	envMetricsAttributeLimit    = "PODTRACE_WORKLOAD_METRICS_ATTRIBUTE_CARDINALITY"
	envMetricsContainerRows     = "PODTRACE_WORKLOAD_METRICS_CONTAINER_ROW_BUDGET"

	envInspectionsEnabled    = "PODTRACE_INSPECTIONS"
	envInspectionsInterval   = "PODTRACE_INSPECTIONS_INTERVAL"
	envInspectionsAlerts     = "PODTRACE_INSPECTIONS_ALERTS"
	envInspectionsBudget     = "PODTRACE_INSPECTIONS_BUDGET"
	envInspectionErrorRate   = "PODTRACE_INSPECTIONS_ERROR_RATE_PCT"
	envInspectionMinRequests = "PODTRACE_INSPECTIONS_MIN_REQUEST_RATE"
	envInspectionMeanLatency = "PODTRACE_INSPECTIONS_MEAN_LATENCY"
	envInspectionsHoldTime   = "PODTRACE_INSPECTIONS_HOLD_TIME"
	envInspectionAcquireMean = "PODTRACE_INSPECTIONS_ACQUIRE_MEAN"
	envInspectionCPUBlocked  = "PODTRACE_INSPECTIONS_CPU_BLOCKED_MEAN"
	envInspectionPoolWarn    = "PODTRACE_INSPECTIONS_POOL_UTILIZATION_PCT"
	envInspectionDNSSlow     = "PODTRACE_INSPECTIONS_DNS_SLOW_LOOKUP_PCT"
	envInspectionFSSlow      = "PODTRACE_INSPECTIONS_FS_SLOW_OPERATIONS_PCT"
	envInspectionDNSFailure  = "PODTRACE_INSPECTIONS_DNS_FAILURE_PCT"
	envInspectionTLSFailure  = "PODTRACE_INSPECTIONS_TLS_HANDSHAKE_FAILURE_PCT"
	envInspectionLockWait    = "PODTRACE_INSPECTIONS_LOCK_WAIT_MEAN"
)

// boolEnv renders a resolved toggle.
func boolEnv(name string, value bool) corev1.EnvVar {
	return corev1.EnvVar{Name: name, Value: strconv.FormatBool(value)}
}

// metricsEnv renders AgentMetricsSpec onto the agent container's
// environment.
func metricsEnv(spec *podtracev1alpha1.AgentMetricsSpec) []corev1.EnvVar {
	if !spec.MetricsEnabled() {
		return []corev1.EnvVar{boolEnv(envMetricsEnabled, false)}
	}

	env := []corev1.EnvVar{
		boolEnv(envMetricsEnabled, true),
		boolEnv(envMetricsNativeHistograms, spec.NativeHistogramsEnabled()),
		boolEnv(envMetricsKernelAggregation, spec.KernelAggregationEnabled()),
		boolEnv(envMetricsFilesystem, spec.FilesystemEnabled()),
	}
	if spec == nil {
		return append(env, inspectionsEnv(nil)...)
	}

	if namespaces := sanitizeExcludedNamespaces(spec.ExcludeNamespaces); len(namespaces) > 0 {
		env = append(env, corev1.EnvVar{
			Name:  envMetricsExcludeNamespaces,
			Value: strings.Join(namespaces, ","),
		})
	}
	if spec.SeriesBudget != nil {
		env = append(env, corev1.EnvVar{
			Name:  envMetricsSeriesBudget,
			Value: strconv.FormatInt(int64(*spec.SeriesBudget), 10),
		})
	}
	if spec.ContainerRowBudget != nil {
		env = append(env, corev1.EnvVar{
			Name:  envMetricsContainerRows,
			Value: strconv.FormatInt(int64(*spec.ContainerRowBudget), 10),
		})
	}
	if spec.SemanticConventions {
		env = append(env, corev1.EnvVar{Name: envMetricsSemanticConv, Value: "true"})
	}
	if spec.AttributeCardinality != nil {
		env = append(env, corev1.EnvVar{
			Name:  envMetricsAttributeLimit,
			Value: strconv.FormatInt(int64(*spec.AttributeCardinality), 10),
		})
	}
	if labels := spec.Labels; labels != nil {
		if labels.Pod {
			env = append(env, corev1.EnvVar{Name: envMetricsPodLabel, Value: "true"})
		}
		if labels.Process {
			env = append(env, corev1.EnvVar{Name: envMetricsProcessLabel, Value: "true"})
		}
	}
	return append(env, inspectionsEnv(spec.Inspections)...)
}

// inspectionsEnv renders AgentInspectionsSpec onto the agent container's
// environment.
func inspectionsEnv(spec *podtracev1alpha1.AgentInspectionsSpec) []corev1.EnvVar {
	if !spec.IsEnabled() {
		return []corev1.EnvVar{boolEnv(envInspectionsEnabled, false)}
	}

	env := []corev1.EnvVar{
		boolEnv(envInspectionsEnabled, true),
		boolEnv(envInspectionsAlerts, spec.RaiseAlerts()),
	}
	if spec == nil {
		return env
	}

	if spec.Interval != nil && spec.Interval.Duration > 0 {
		env = append(env, corev1.EnvVar{
			Name:  envInspectionsInterval,
			Value: spec.Interval.Duration.String(),
		})
	}
	if spec.Budget != nil {
		env = append(env, corev1.EnvVar{
			Name:  envInspectionsBudget,
			Value: strconv.FormatInt(int64(*spec.Budget), 10),
		})
	}

	if spec.HoldTime != nil && spec.HoldTime.Duration > 0 {
		env = append(env, corev1.EnvVar{
			Name:  envInspectionsHoldTime,
			Value: spec.HoldTime.Duration.String(),
		})
	}

	t := spec.Thresholds
	if t == nil {
		return env
	}
	if t.ErrorRatePercent != nil {
		env = append(env, corev1.EnvVar{
			Name:  envInspectionErrorRate,
			Value: strconv.FormatInt(int64(*t.ErrorRatePercent), 10),
		})
	}
	if t.MinRequestsPerMinute != nil {
		env = append(env, corev1.EnvVar{
			Name:  envInspectionMinRequests,
			Value: perMinuteAsPerSecond(*t.MinRequestsPerMinute),
		})
	}
	if t.MeanLatency != nil && t.MeanLatency.Duration > 0 {
		env = append(env, corev1.EnvVar{
			Name:  envInspectionMeanLatency,
			Value: t.MeanLatency.Duration.String(),
		})
	}
	if t.AcquireMean != nil && t.AcquireMean.Duration > 0 {
		env = append(env, corev1.EnvVar{
			Name:  envInspectionAcquireMean,
			Value: t.AcquireMean.Duration.String(),
		})
	}
	if t.CPUBlockedMean != nil {
		env = append(env, corev1.EnvVar{
			Name:  envInspectionCPUBlocked,
			Value: t.CPUBlockedMean.Duration.String(),
		})
	}
	if t.PoolUtilizationPercent != nil {
		env = append(env, corev1.EnvVar{
			Name:  envInspectionPoolWarn,
			Value: strconv.FormatInt(int64(*t.PoolUtilizationPercent), 10),
		})
	}
	if t.DNSSlowLookupPercent != nil {
		env = append(env, corev1.EnvVar{
			Name:  envInspectionDNSSlow,
			Value: strconv.FormatInt(int64(*t.DNSSlowLookupPercent), 10),
		})
	}
	if t.FSSlowOperationsPercent != nil {
		env = append(env, corev1.EnvVar{
			Name:  envInspectionFSSlow,
			Value: strconv.FormatInt(int64(*t.FSSlowOperationsPercent), 10),
		})
	}
	if t.DNSFailurePercent != nil {
		env = append(env, corev1.EnvVar{
			Name:  envInspectionDNSFailure,
			Value: strconv.FormatInt(int64(*t.DNSFailurePercent), 10),
		})
	}
	if t.TLSHandshakeFailurePercent != nil {
		env = append(env, corev1.EnvVar{
			Name:  envInspectionTLSFailure,
			Value: strconv.FormatInt(int64(*t.TLSHandshakeFailurePercent), 10),
		})
	}
	if t.LockWaitMean != nil && t.LockWaitMean.Duration > 0 {
		env = append(env, corev1.EnvVar{
			Name:  envInspectionLockWait,
			Value: t.LockWaitMean.Duration.String(),
		})
	}
	return env
}

// perMinuteAsPerSecond renders a per-minute count as a per-second rate.
func perMinuteAsPerSecond(perMinute int32) string {
	return strconv.FormatFloat(float64(perMinute)/60, 'g', -1, 64)
}

// sanitizeExcludedNamespaces drops blanks and duplicates and returns the
// result in the order given.
func sanitizeExcludedNamespaces(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, name := range in {
		name = strings.TrimSpace(name)
		if name == "" || strings.ContainsAny(name, ",= \t\n") {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

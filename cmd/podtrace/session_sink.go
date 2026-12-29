package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/util/retry"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/diagnose"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/hostfs"
	"github.com/gma1k/podtrace/internal/logger"
	"github.com/gma1k/podtrace/internal/redactor"
	"github.com/gma1k/podtrace/internal/reportsink"
	"github.com/gma1k/podtrace/internal/safeconv"
	"github.com/gma1k/podtrace/internal/tracing"
	"go.uber.org/zap"
)

// finalizeDiagnoseOutputs writes every requested artifact and returns the
// delivery failures, so a session Job whose report never arrived fails
// instead of completing with a missing or empty report.
func finalizeDiagnoseOutputs(ctx context.Context, report string, d *diagnose.Diagnostician, deadline time.Time) error {
	if summaryFile == "" && terminationMessagePath == "" && reportTo == "" {
		return nil
	}
	var errs []string
	sidecarUploads := isObjectStoreURI(reportTo)
	if !sidecarUploads {
		errs = append(errs, deliverReport(ctx, report)...)
	}
	summary := computeSessionSummary(d, os.Getenv("NODE_NAME"))
	summary.Exports = collectSessionExports(exportFlushBudget(deadline, time.Now()))
	errs = append(errs, writeSummaryArtifacts(summary)...)
	if sidecarUploads {
		errs = append(errs, deliverReport(ctx, report)...)
	}
	if len(errs) > 0 {
		err := fmt.Errorf("session artifact emission: %s", strings.Join(errs, "; "))
		logger.Error("Diagnose artifacts were not delivered", zap.Error(err))
		return err
	}
	return nil
}

// finalizeGracePeriod bounds report delivery after shutdown began so
// a hung sink cannot exceed the pod's termination grace period.
const finalizeGracePeriod = 30 * time.Second

// SessionSummary is the compact, machine-readable summary the CLI emits
// at the end of --diagnose.
type SessionSummary struct {
	TotalEvents    int64  `json:"totalEvents"`
	DNSEvents      int64  `json:"dnsEvents,omitempty"`
	NetEvents      int64  `json:"netEvents,omitempty"`
	FSEvents       int64  `json:"fsEvents,omitempty"`
	CPUEvents      int64  `json:"cpuEvents,omitempty"`
	ProcEvents     int64  `json:"procEvents,omitempty"`
	CryptoEvents   int64  `json:"cryptoEvents,omitempty"`
	USDTEvents     int64  `json:"usdtEvents,omitempty"`
	ErrorsDetected int32  `json:"errorsDetected,omitempty"`
	DurationMS     int64  `json:"durationMs,omitempty"`
	Node           string `json:"node,omitempty"`

	Exports []SessionExportStatus `json:"exports,omitempty"`
}

// SessionExportStatus is one exporter's delivery record for the session,
// so the operator can tell a session whose spans never left the node from
// one that delivered them.
type SessionExportStatus struct {
	Exporter      string `json:"exporter"`
	Succeeded     int64  `json:"succeeded,omitempty"`
	Failed        int64  `json:"failed,omitempty"`
	RejectedSpans int64  `json:"rejectedSpans,omitempty"`
	LastError     string `json:"lastError,omitempty"`
}

const maxExportErrorBytes = 300

var sessionExportStatus func(flushBudget time.Duration) []tracing.ExporterStatus

type exportStatusSource interface {
	Flush(ctx context.Context)
	ExportStatus() []tracing.ExporterStatus
}

// flushingExportStatus builds the sessionExportStatus hook for src, flushing
// pending spans first, for at most the given budget, so the status covers the
// final batch.
func flushingExportStatus(src exportStatusSource) func(time.Duration) []tracing.ExporterStatus {
	return func(flushBudget time.Duration) []tracing.ExporterStatus {
		ctx, cancel := context.WithTimeout(context.Background(), flushBudget)
		defer cancel()
		src.Flush(ctx)
		return src.ExportStatus()
	}
}

func collectSessionExports(flushBudget time.Duration) []SessionExportStatus {
	if sessionExportStatus == nil {
		return nil
	}
	var out []SessionExportStatus
	for _, st := range sessionExportStatus(flushBudget) {
		lastError := st.LastError
		if len(lastError) > maxExportErrorBytes {
			lastError = strings.ToValidUTF8(lastError[:maxExportErrorBytes], "") + "..."
		}
		out = append(out, SessionExportStatus{
			Exporter:      st.Exporter,
			Succeeded:     st.SucceededBatches,
			Failed:        st.FailedBatches,
			RejectedSpans: st.RejectedSpans,
			LastError:     lastError,
		})
	}
	return out
}

// computeSessionSummary rolls up every event a Diagnostician saw into the
// small struct Kubernetes surfaces in pod status.
func computeSessionSummary(d *diagnose.Diagnostician, node string) SessionSummary {
	summary := SessionSummary{
		TotalEvents:    int64(d.EventsSeen()),
		ErrorsDetected: safeconv.IntToInt32(d.ErrorsSeen()),
		DurationMS:     d.EndTime().Sub(d.StartTime()).Milliseconds(),
		Node:           node,
	}
	for typ, n := range d.EventsSeenByType() {
		count := int64(n)
		switch events.FilterCategoryOf(typ) {
		case events.FilterCategoryDNS:
			summary.DNSEvents += count
		case events.FilterCategoryNet:
			summary.NetEvents += count
		case events.FilterCategoryFS:
			summary.FSEvents += count
		case events.FilterCategoryCPU:
			summary.CPUEvents += count
		case events.FilterCategoryProc:
			summary.ProcEvents += count
		case events.FilterCategoryCrypto:
			summary.CryptoEvents += count
		case events.FilterCategoryUSDT:
			summary.USDTEvents += count
		}
	}
	return summary
}

// writeSummaryArtifacts writes the summary where the operator and the
// uploader sidecar read it, returning what failed:
//
//   - summaryFile: full-fat JSON including per-category breakdown.
//   - terminationMessagePath: compact JSON (<=4KB) surfaced in pod status
//     via Kubernetes' terminationMessagePath contract.
func writeSummaryArtifacts(summary SessionSummary) []string {
	var errs []string
	if summaryFile != "" {
		if err := writeSummaryFile(summaryFile, summary); err != nil {
			errs = append(errs, fmt.Sprintf("summary-file: %v", err))
		}
	}
	if terminationMessagePath != "" {
		if err := writeTerminationMessage(terminationMessagePath, summary); err != nil {
			errs = append(errs, fmt.Sprintf("termination-message: %v", err))
		}
	}
	return errs
}

// deliverReport sends the human-readable report (the "full artifact" per
// spec.reportRef) to --report-to, returning what failed. It outlives ctx, so
// a stopped run still delivers its report.
func deliverReport(ctx context.Context, reportText string) []string {
	if reportTo == "" {
		return nil
	}
	deliverCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalizeGracePeriod)
	defer cancel()
	if err := uploadReport(deliverCtx, reportTo, reportText); err != nil {
		return []string{fmt.Sprintf("report-to: %v", err)}
	}
	return nil
}

// k8sTerminationLog is the fixed kubelet termination-message path, the one
// artifact target that legitimately lives outside the session run directory.
const k8sTerminationLog = "/dev/termination-log"

// writeArtifactFile writes a session artifact, confining it to
// config.ArtifactBaseDir() when the operator has set one (the privileged Job
// context).
func writeArtifactFile(path string, data []byte, perm os.FileMode) error {
	base := config.ArtifactBaseDir()
	if base == "" || path == k8sTerminationLog {
		return hostfs.WriteFile(path, data, perm)
	}
	return hostfs.WriteFileWithin(base, path, data, perm)
}

// writeSummaryFile writes the JSON summary to the given path.
// summary content when the CLI succeeds.
func writeSummaryFile(path string, summary SessionSummary) error {
	data, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	return writeArtifactFile(path, data, 0o644)
}

// writeTerminationMessage writes a compact JSON encoding of the summary
// so the apiserver surfaces it in Pod.Status.ContainerStatuses[].
// State.Terminated.Message.
func writeTerminationMessage(path string, summary SessionSummary) error {
	data, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	const maxTerminationBytes = 4096
	if len(data) > maxTerminationBytes {
		return fmt.Errorf("summary JSON %d bytes exceeds 4KB termination message limit", len(data))
	}
	return writeArtifactFile(path, data, 0o600)
}

var objectStoreReportFile = "/var/run/podtrace/report.txt"

// redactReportText scrubs the rendered report before it is persisted to any
// sink.
func redactReportText(reportText string) string {
	red, err := redactor.DefaultWithCustomRules(config.RedactCustomRules)
	if err != nil {
		logger.Warn("custom redaction rules invalid; redacting report with defaults only", zap.Error(err))
	}
	return red.RedactText(reportText)
}

// validateReportTo rejects a --report-to this process cannot deliver, so a
// bad sink fails before the trace instead of after it.
func validateReportTo(spec string) error {
	if spec == "" {
		return nil
	}
	if isObjectStoreURI(spec) {
		if config.ArtifactBaseDir() == "" {
			return fmt.Errorf("--report-to %q: object-store reports are uploaded by a session Job's report-uploader sidecar; use a PodTraceSession with spec.reportRef.objectStore, or configmap|secret/<namespace>/<name>", spec)
		}
		return nil
	}
	kind, _, _, err := parseReportToSpec(spec)
	if err != nil {
		return err
	}
	if kind != "configmap" && kind != "secret" {
		return fmt.Errorf("unsupported report-to kind %q (want configmap|secret)", kind)
	}
	return nil
}

func uploadReport(ctx context.Context, spec, reportText string) error {
	if err := validateReportTo(spec); err != nil {
		return err
	}
	reportText = redactReportText(reportText)
	if isObjectStoreURI(spec) {

		if err := hostfs.WriteFileAtomic(objectStoreReportFile, []byte(reportText), 0o644); err != nil {
			return fmt.Errorf("write report file for sidecar: %w", err)
		}
		return nil
	}
	kind, namespace, name, _ := parseReportToSpec(spec)

	client, err := buildInClusterClient()
	if err != nil {
		return fmt.Errorf("build kubernetes client: %w", err)
	}

	writeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	key := reportDataKey()
	switch kind {
	case "configmap":
		return upsertReportConfigMap(writeCtx, client, namespace, name, key, reportText)
	default:
		return upsertReportSecret(writeCtx, client, namespace, name, key, reportText)
	}
}

// parseReportToSpec breaks a string of the form "kind/namespace/name"
// into its three components.
func parseReportToSpec(spec string) (kind, namespace, name string, err error) {
	parts := strings.Split(spec, "/")
	if len(parts) != 3 {
		return "", "", "", fmt.Errorf("report-to must be kind/namespace/name, got %q", spec)
	}
	for i, p := range parts {
		if strings.TrimSpace(p) == "" {
			return "", "", "", fmt.Errorf("report-to part %d is empty: %q", i, spec)
		}
	}
	return strings.ToLower(parts[0]), parts[1], parts[2], nil
}

// reportDataKey returns the ConfigMap/Secret data key the session report is
// written under.
func reportDataKey() string {
	node := os.Getenv("NODE_NAME")
	if node == "" {
		return "report.txt"
	}
	return "report-" + sanitizeReportKeySegment(node) + ".txt"
}

// sanitizeReportKeySegment maps a node name onto the characters a ConfigMap /
// Secret data key allows ([-._a-zA-Z0-9]).
func sanitizeReportKeySegment(s string) string {
	b := []byte(s)
	for i, c := range b {
		if !isReportKeyByte(c) {
			b[i] = '-'
		}
	}
	return string(b)
}

// isReportKeyByte reports whether c is valid in a ConfigMap/Secret data key
// ([-._a-zA-Z0-9]).
func isReportKeyByte(c byte) bool {
	return c == '-' || c == '.' || c == '_' ||
		(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

var reportSinkLabels = map[string]string{
	"podtrace.io/managed-by": "podtrace-cli",
	"podtrace.io/kind":       "session-report",
}

// fitReports shortens the reports of an object that would be too large for
// the API server to accept.
func fitReports[V ~string | ~[]byte](data map[string]V, otherBytes int) {
	if shortened := reportsink.Fit(data, otherBytes); len(shortened) > 0 {
		logger.Warn("Reports shortened to fit the 1 MiB one ConfigMap or Secret may hold; use spec.reportRef.objectStore for full reports",
			zap.Strings("keys", shortened))
	}
}

// upsertReportConfigMap writes reportText under the given per-node data key,
// creating the ConfigMap if absent.
func upsertReportConfigMap(ctx context.Context, client kubernetes.Interface, namespace, name, key, reportText string) error {
	cms := client.CoreV1().ConfigMaps(namespace)
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		existing, err := cms.Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			cm := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: reportSinkLabels},
				Data:       map[string]string{key: reportText},
			}
			fitReports(cm.Data, 0)
			_, cerr := cms.Create(ctx, cm, metav1.CreateOptions{})
			if cerr == nil || !apierrors.IsAlreadyExists(cerr) {
				return cerr
			}
			existing, err = cms.Get(ctx, name, metav1.GetOptions{})
		}
		if err != nil {
			return err
		}
		if existing.Data == nil {
			existing.Data = map[string]string{}
		}
		existing.Data[key] = reportText
		binaryBytes := 0
		for _, value := range existing.BinaryData {
			binaryBytes += len(value)
		}
		fitReports(existing.Data, binaryBytes)
		_, uerr := cms.Update(ctx, existing, metav1.UpdateOptions{})
		return uerr
	})
	if err != nil {
		return fmt.Errorf("upsert report ConfigMap: %w", err)
	}
	return nil
}

// upsertReportSecret mirrors upsertReportConfigMap for Secret sinks.
func upsertReportSecret(ctx context.Context, client kubernetes.Interface, namespace, name, key, reportText string) error {
	secrets := client.CoreV1().Secrets(namespace)
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		existing, err := secrets.Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			sec := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: reportSinkLabels},
				Type:       corev1.SecretTypeOpaque,
				Data:       map[string][]byte{key: []byte(reportText)},
			}
			fitReports(sec.Data, 0)
			_, cerr := secrets.Create(ctx, sec, metav1.CreateOptions{})
			if cerr == nil || !apierrors.IsAlreadyExists(cerr) {
				return cerr
			}
			existing, err = secrets.Get(ctx, name, metav1.GetOptions{})
		}
		if err != nil {
			return err
		}
		if existing.Data == nil {
			existing.Data = map[string][]byte{}
		}
		existing.Data[key] = []byte(reportText)
		fitReports(existing.Data, 0)
		_, uerr := secrets.Update(ctx, existing, metav1.UpdateOptions{})
		if apierrors.IsForbidden(uerr) {
			return replaceReportSecret(ctx, secrets, existing)
		}
		return uerr
	})
	if err != nil {
		return fmt.Errorf("upsert report Secret: %w", err)
	}
	return nil
}

// replaceReportSecret writes a Secret the session ServiceAccount may get,
// delete and create but not update: the operator can only grant the verbs it
// holds itself, and it holds secrets update in no namespace but its own. The
// delete is pinned to the UID that was read, and the replacement keeps the
// labels and annotations the operator put on the staging Secret.
func replaceReportSecret(ctx context.Context, secrets typedcorev1.SecretInterface, existing *corev1.Secret) error {
	uid := existing.UID
	if err := secrets.Delete(ctx, existing.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}}); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	replacement := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        existing.Name,
			Namespace:   existing.Namespace,
			Labels:      existing.Labels,
			Annotations: existing.Annotations,
		},
		Type: existing.Type,
		Data: existing.Data,
	}
	err := retry.OnError(replaceCreateBackoff, func(err error) bool {
		return ctx.Err() == nil && retriableCreateError(err)
	}, func() error {
		_, err := secrets.Create(ctx, replacement, metav1.CreateOptions{})
		return err
	})
	if apierrors.IsAlreadyExists(err) {
		return apierrors.NewConflict(corev1.Resource("secrets"), existing.Name, err)
	}
	if err != nil {
		return fmt.Errorf("recreate report Secret %s/%s after deleting it (staged reports in it are lost): %w", existing.Namespace, existing.Name, err)
	}
	return nil
}

var replaceCreateBackoff = wait.Backoff{Steps: 6, Duration: 200 * time.Millisecond, Factor: 2, Jitter: 0.1}

// retriableCreateError reports whether a Secret create may succeed when
// repeated. AlreadyExists is a lost race the caller resolves by re-reading.
func retriableCreateError(err error) bool {
	switch {
	case apierrors.IsAlreadyExists(err), apierrors.IsForbidden(err), apierrors.IsUnauthorized(err),
		apierrors.IsInvalid(err), apierrors.IsBadRequest(err), apierrors.IsNotFound(err),
		apierrors.IsMethodNotSupported(err), apierrors.IsRequestEntityTooLargeError(err):
		return false
	}
	return true
}

// buildInClusterClient constructs a kubernetes.Interface for the report
// sink: the Job pod's ServiceAccount inside the cluster, and the --kubeconfig
// cluster when a workstation run uploads its own report.
func buildInClusterClient() (kubernetes.Interface, error) {
	cfg, _, err := clusterAccess().RESTConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}
	return kubernetes.NewForConfig(cfg)
}

package tracker

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/sanitize"
)

// PodCommunication is what the source pod did with one peer: the
// connections it opened, which a connect event marks, and the sends and
// receives on them, each with their own latency.
type PodCommunication struct {
	SourcePod        string
	TargetPod        string
	TargetService    string
	Namespace        string
	ConnectionCount  int
	OperationCount   int
	TotalBytes       uint64
	ConnectLatency   time.Duration
	OperationLatency time.Duration
	ErrorCount       int
	LastSeen         time.Time
	FirstSeen        time.Time
}

type PodCommunicationTracker struct {
	mu              sync.RWMutex
	communications  map[string]*PodCommunication
	sourcePod       string
	sourceNamespace string
}

func NewPodCommunicationTracker(sourcePod, sourceNamespace string) *PodCommunicationTracker {
	return &PodCommunicationTracker{
		communications:  make(map[string]*PodCommunication),
		sourcePod:       sourcePod,
		sourceNamespace: sourceNamespace,
	}
}

func (pct *PodCommunicationTracker) ProcessEvent(event *events.Event, k8sContext interface{}) {
	if event == nil {
		return
	}

	if !isNetworkEvent(event.Type) {
		return
	}

	var targetPod, targetService, targetNamespace string

	if ctx, ok := k8sContext.(map[string]interface{}); ok {
		if pod, ok := ctx["target_pod"].(string); ok {
			targetPod = pod
		}
		if svc, ok := ctx["target_service"].(string); ok {
			targetService = svc
		}
		if ns, ok := ctx["target_namespace"].(string); ok {
			targetNamespace = ns
		}
		if ns, ok := ctx["service_namespace"].(string); ok && targetNamespace == "" && targetService != "" {
			targetNamespace = ns
		}
	}

	if targetPod == "" && targetService == "" {
		return
	}

	key := pct.getKey(targetPod, targetService, targetNamespace)
	timestamp := event.TimestampTime()

	pct.mu.Lock()
	defer pct.mu.Unlock()

	comm, exists := pct.communications[key]
	if !exists {
		comm = &PodCommunication{
			SourcePod:     pct.sourcePod,
			TargetPod:     targetPod,
			TargetService: targetService,
			Namespace:     targetNamespace,
			FirstSeen:     timestamp,
			LastSeen:      timestamp,
		}
		pct.communications[key] = comm
	}

	comm.LastSeen = timestamp
	switch event.Type {
	case events.EventConnect:
		comm.ConnectionCount++
		comm.ConnectLatency += event.Latency()
	case events.EventConnectResult:
	default:
		comm.OperationCount++
		comm.OperationLatency += event.Latency()
		if event.Bytes > 0 {
			comm.TotalBytes += event.Bytes
		}
	}

	if communicationFailed(event) {
		comm.ErrorCount++
	}
}

// communicationFailed decides whether event counts as an error between the
// pods, by the same rules the TCP, UDP and Connections sections use.
func communicationFailed(event *events.Event) bool {
	switch event.Type {
	case events.EventConnect, events.EventConnectResult:
		return event.IsError()
	default:
		return event.TransferFailed()
	}
}

func (pct *PodCommunicationTracker) getKey(targetPod, targetService, namespace string) string {
	if targetService != "" {
		return fmt.Sprintf("%s->%s/%s", pct.sourcePod, targetService, namespace)
	}
	if targetPod != "" {
		return fmt.Sprintf("%s->%s/%s", pct.sourcePod, targetPod, namespace)
	}
	return ""
}

func (pct *PodCommunicationTracker) GetSummary() []PodCommunicationSummary {
	pct.mu.RLock()
	defer pct.mu.RUnlock()

	var summaries []PodCommunicationSummary
	for _, comm := range pct.communications {
		var avgConnect, avgOperation time.Duration
		if comm.ConnectionCount > 0 {
			avgConnect = comm.ConnectLatency / time.Duration(comm.ConnectionCount)
		}
		if comm.OperationCount > 0 {
			avgOperation = comm.OperationLatency / time.Duration(comm.OperationCount)
		}

		target := comm.TargetService
		if target == "" {
			target = comm.TargetPod
		}

		summaries = append(summaries, PodCommunicationSummary{
			Target:              target,
			Namespace:           comm.Namespace,
			ConnectionCount:     comm.ConnectionCount,
			OperationCount:      comm.OperationCount,
			TotalBytes:          comm.TotalBytes,
			AvgConnectLatency:   avgConnect,
			AvgOperationLatency: avgOperation,
			ErrorCount:          comm.ErrorCount,
			LastSeen:            comm.LastSeen,
		})
	}

	sort.Slice(summaries, func(i, j int) bool {
		ai := summaries[i].ConnectionCount + summaries[i].OperationCount
		aj := summaries[j].ConnectionCount + summaries[j].OperationCount
		if ai != aj {
			return ai > aj
		}
		if summaries[i].Target != summaries[j].Target {
			return summaries[i].Target < summaries[j].Target
		}
		return summaries[i].Namespace < summaries[j].Namespace
	})

	return summaries
}

type PodCommunicationSummary struct {
	Target              string
	Namespace           string
	ConnectionCount     int
	OperationCount      int
	TotalBytes          uint64
	AvgConnectLatency   time.Duration
	AvgOperationLatency time.Duration
	ErrorCount          int
	LastSeen            time.Time
}

func isNetworkEvent(eventType events.EventType) bool {
	return eventType == events.EventConnect ||
		eventType == events.EventConnectResult ||
		eventType == events.EventTCPSend ||
		eventType == events.EventTCPRecv ||
		eventType == events.EventUDPSend ||
		eventType == events.EventUDPRecv
}

func GeneratePodCommunicationReport(summaries []PodCommunicationSummary) string {
	if len(summaries) == 0 {
		return ""
	}

	report := "Pod-to-Pod Communication:\n"
	report += fmt.Sprintf("  Total pod/service pairs: %d\n", len(summaries))
	report += "  Top communications:\n"

	maxDisplay := config.MaxConnectionTargets
	if len(summaries) < maxDisplay {
		maxDisplay = len(summaries)
	}

	for i := 0; i < maxDisplay; i++ {
		summary := summaries[i]
		report += fmt.Sprintf("    - %s (namespace: %s):\n", sanitize.Terminal(summary.Target), sanitize.Terminal(summary.Namespace))
		report += fmt.Sprintf("        Connections: %d\n", summary.ConnectionCount)
		if summary.OperationCount > 0 {
			report += fmt.Sprintf("        Send/receive operations: %d\n", summary.OperationCount)
		}
		if summary.TotalBytes > 0 {
			report += fmt.Sprintf("        Total bytes: %s\n", formatBytes(summary.TotalBytes))
		}
		if summary.AvgConnectLatency > 0 {
			report += fmt.Sprintf("        Avg connect latency: %.2fms\n", float64(summary.AvgConnectLatency.Nanoseconds())/float64(config.NSPerMS))
		}
		if summary.AvgOperationLatency > 0 {
			report += fmt.Sprintf("        Avg send/receive latency: %.2fms\n", float64(summary.AvgOperationLatency.Nanoseconds())/float64(config.NSPerMS))
		}
		if summary.ErrorCount > 0 {
			report += fmt.Sprintf("        Errors: %d\n", summary.ErrorCount)
		}
		report += fmt.Sprintf("        Last seen: %s\n", summary.LastSeen.Format("15:04:05.000"))
	}

	report += "\n"
	return report
}

func formatBytes(bytes uint64) string {
	const (
		KB = 1024
		MB = 1024 * KB
		GB = 1024 * MB
	)

	switch {
	case bytes >= GB:
		return fmt.Sprintf("%.2f GB", float64(bytes)/float64(GB))
	case bytes >= MB:
		return fmt.Sprintf("%.2f MB", float64(bytes)/float64(MB))
	case bytes >= KB:
		return fmt.Sprintf("%.2f KB", float64(bytes)/float64(KB))
	default:
		return fmt.Sprintf("%d B", bytes)
	}
}

package detector

import (
	"slices"

	"github.com/gma1k/podtrace/internal/alerting"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
)

var SessionIDs = []ID{IDConnectionFailureRate, IDRTTSpikeRate, IDResourceSaturation}

// DetectIssues returns the typed issues present in a batch of events, taken
// to be every event.
func DetectIssues(allEvents []*events.Event, errorRateThreshold, rttSpikeThreshold float64) []Issue {
	return DetectIssuesWithResourcePeaks(allEvents, ResourcePeaks(allEvents), errorRateThreshold, rttSpikeThreshold)
}

// DetectIssuesWithResourcePeaks is DetectIssues with the highest utilization
// each resource type reached counted apart from allEvents, which may be a
// sample that let the peak go.
func DetectIssuesWithResourcePeaks(allEvents []*events.Event, resourcePeaks map[uint32]int, errorRateThreshold, rttSpikeThreshold float64) []Issue {
	var issues []Issue

	var connectEvents []*events.Event
	for _, e := range allEvents {
		if e == nil {
			continue
		}
		if events.CountsAsConnectionAttempt(e.Type, e.Error != 0) &&
			!events.IsUnreachableConnect(e) && !events.IsUnansweredConnect(e) {
			connectEvents = append(connectEvents, e)
		}
	}

	if len(connectEvents) > 0 {
		errors := 0
		for _, e := range connectEvents {
			if e.Error != 0 {
				errors++
			}
		}
		errorRate := float64(errors) / float64(len(connectEvents)) * 100
		if errorRate > errorRateThreshold {
			issues = append(issues, Issue{
				ID:       IDConnectionFailureRate,
				Severity: alerting.SeverityWarning,
				Evidence: []Evidence{
					evidence("error_rate", errorRate, errorRateThreshold, "%"),
					evidence("failed_connections", float64(errors), 0, "count"),
					evidence("total_connections", float64(len(connectEvents)), 0, "count"),
				},
				Remediation: "Check the destination's readiness and any NetworkPolicy or " +
					"firewall between the two; the service map shows which peer is failing.",
				Message: fmtRate("High connection failure rate: %.1f%% (%d/%d) (threshold: %.1f%%)",
					errorRate, errors, len(connectEvents), errorRateThreshold),
			})
		}
	}

	var tcpEvents []*events.Event
	for _, e := range allEvents {
		if e == nil {
			continue
		}
		if e.Type == events.EventTCPSend || e.Type == events.EventTCPRecv {
			tcpEvents = append(tcpEvents, e)
		}
	}

	if len(tcpEvents) > 0 {
		spikes := 0
		for _, e := range tcpEvents {
			if float64(e.LatencyNS)/float64(config.NSPerMS) > rttSpikeThreshold {
				spikes++
			}
		}
		spikeRate := float64(spikes) / float64(len(tcpEvents)) * 100
		if spikeRate > config.SpikeRateThreshold {
			issues = append(issues, Issue{
				ID:       IDRTTSpikeRate,
				Severity: alerting.SeverityWarning,
				Evidence: []Evidence{
					evidence("spike_rate", spikeRate, config.SpikeRateThreshold, "%"),
					evidence("rtt_threshold", rttSpikeThreshold, rttSpikeThreshold, "ms"),
					evidence("spikes", float64(spikes), 0, "count"),
					evidence("total_operations", float64(len(tcpEvents)), 0, "count"),
				},
				Remediation: "Round trips are slow on the wire rather than in the application; " +
					"check node saturation and the network path to the peer.",
				Message: fmtRate("High TCP RTT spike rate: %.1f%% (%d/%d) (threshold: %.1fms)",
					spikeRate, spikes, len(tcpEvents), rttSpikeThreshold),
			})
		}
	}

	for _, alert := range resourceAlerts(resourcePeaks) {
		severity, firing := severityForUtilization(alert.utilization,
			config.AlertWarnPct, config.AlertCritPct, config.AlertEmergPct)
		if !firing {
			continue
		}
		issues = append(issues, Issue{
			ID:       IDResourceSaturation,
			Severity: severity,
			Subject:  Subject{Resource: alert.name},
			Evidence: []Evidence{
				evidence("utilization", float64(alert.utilization), float64(config.AlertWarnPct), "%"),
			},
			Remediation: "Raise the container's limit for this resource, or reduce what the " +
				"workload asks of it; saturation here shows up as latency everywhere else.",
			Message: fmtRate("Resource limit %s: %s - %d%% utilization (threshold: %d%% warning, %d%% critical, %d%% emergency)",
				severityLabel(severity), alert.name, alert.utilization,
				config.AlertWarnPct, config.AlertCritPct, config.AlertEmergPct),
		})
	}

	return issues
}

// ResourcePeaks is the highest utilization each resource type reached in
// evs. A resource-limit event carries the percentage in Error and the type in
// TCPState; a negative percentage is not physical and is skipped.
func ResourcePeaks(evs []*events.Event) map[uint32]int {
	var peaks map[uint32]int
	for _, e := range evs {
		if e == nil || e.Type != events.EventResourceLimit || e.Error < 0 {
			continue
		}
		if peaks == nil {
			peaks = make(map[uint32]int)
		}
		if current, ok := peaks[e.TCPState]; !ok || int(e.Error) > current {
			peaks[e.TCPState] = int(e.Error)
		}
	}
	return peaks
}

type resourceAlert struct {
	name        string
	utilization int
}

// resourceAlerts names each peak and keeps the highest per name, since every
// unknown type is named "Resource", in the order of the lowest type under
// each name, so issues and their alerts come out the same on every run.
func resourceAlerts(peaks map[uint32]int) []resourceAlert {
	types := make([]uint32, 0, len(peaks))
	for t := range peaks {
		types = append(types, t)
	}
	slices.Sort(types)
	var out []resourceAlert
	at := make(map[string]int)
	for _, t := range types {
		name := resourceName(t)
		if i, ok := at[name]; ok {
			out[i].utilization = max(out[i].utilization, peaks[t])
			continue
		}
		at[name] = len(out)
		out = append(out, resourceAlert{name: name, utilization: peaks[t]})
	}
	return out
}

func resourceName(resourceType uint32) string {
	switch resourceType {
	case 0:
		return "CPU"
	case 1:
		return "Memory"
	case 2:
		return "I/O"
	default:
		return "Resource"
	}
}

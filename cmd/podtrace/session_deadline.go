package main

import (
	"fmt"
	"time"

	"github.com/gma1k/podtrace/internal/config"
)

// sessionReportMargin is the time kept before the deadline to write, export
// and upload the report.
const sessionReportMargin = 15 * time.Second

// reportDeliveryReserve is the part of sessionReportMargin kept for writing,
// exporting and uploading once the report is built.
const reportDeliveryReserve = 5 * time.Second

// sessionExportFlushTimeout bounds the flush of pending spans when no
// deadline is near.
const sessionExportFlushTimeout = 30 * time.Second

// minExportFlush is the least time the flush is given, so a collector that
// answers promptly still gets the last spans of a run short on time.
const minExportFlush = time.Second

// processExitReserve is the time kept before the deadline for the process to
// exit, the report uploader to finish and the Job to be recorded as complete,
// which takes a few seconds after the exit.
const processExitReserve = 6 * time.Second

// exportFlushReserve is the time kept before the deadline once the flush
// ends: the summary, an object-store report and the exit follow it.
const exportFlushReserve = processExitReserve + time.Second

// minTracingShutdown is the least time closing the exporters is given.
const minTracingShutdown = 500 * time.Millisecond

// minReportBudget is the least time a report is given, so a run that is
// already past its deadline still says what it can.
const minReportBudget = time.Second

// minSessionCollection is the shortest collection a run still makes when the
// deadline is nearly spent, so that the report has something in it.
const minSessionCollection = time.Second

// parseSessionDeadline reads the --session-deadline flag; an empty flag means
// the run has no deadline.
func parseSessionDeadline(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid --session-deadline %q: %w", s, err)
	}
	return t, nil
}

// collectionWindow returns how long to collect, and whether that is less than
// was requested because the deadline leaves no more time.
func collectionWindow(requested time.Duration, deadline, now time.Time) (time.Duration, bool) {
	if deadline.IsZero() {
		return requested, false
	}
	left := deadline.Sub(now) - sessionReportMargin
	if left >= requested {
		return requested, false
	}
	if left < minSessionCollection {
		left = minSessionCollection
	}
	return left, true
}

// reportBudget is how long building the whole report may take: the
// configured report timeout, cut so that delivery still fits before the
// session's deadline when there is one.
func reportBudget(deadline, now time.Time) time.Duration {
	budget := config.ReportGenerationTimeout
	if !deadline.IsZero() {
		budget = min(budget, deadline.Sub(now)-reportDeliveryReserve)
	}
	return max(budget, minReportBudget)
}

// exportFlushBudget is how long delivering the pending spans may take, cut so
// that the remaining artifacts still fit before the deadline.
func exportFlushBudget(deadline, now time.Time) time.Duration {
	budget := sessionExportFlushTimeout
	if !deadline.IsZero() {
		budget = min(budget, deadline.Sub(now)-exportFlushReserve)
	}
	return max(budget, minExportFlush)
}

// tracingShutdownBudget is how long closing the exporters may take: the
// configured shutdown timeout, cut so that the Job completes before the
// deadline.
func tracingShutdownBudget(deadline, now time.Time) time.Duration {
	budget := config.ShutdownTimeout
	if !deadline.IsZero() {
		budget = min(budget, max(deadline.Sub(now)-processExitReserve, minTracingShutdown))
	}
	return budget
}

// shortenedCollectionNote heads a report whose collection was cut short.
func shortenedCollectionNote(requested, collected time.Duration) string {
	return fmt.Sprintf("Note: collected for %s of the requested %s. Starting the trace took long enough "+
		"that collecting for longer would have run past the session's deadline; raise the TracerConfig's "+
		"spec.session.activeDeadlineOffset to give sessions more time.\n\n",
		collected.Round(time.Second), requested.Round(time.Second))
}

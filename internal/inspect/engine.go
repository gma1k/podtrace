package inspect

import (
	"maps"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gma1k/podtrace/internal/alerting"
	"github.com/gma1k/podtrace/internal/diagnose/detector"
)

const DefaultBudget = 512

// The engine turns "true right now" into "worth telling someone".
type Observer interface {
	IssueActivated(issue detector.Issue)
	IssueCleared(issue detector.Issue)
	IssueEvicted(issue detector.Issue)
}

// Options configures an Engine.
type Options struct {
	Source FamilySource

	Gatherer prometheus.Gatherer

	Registerer prometheus.Registerer

	Rules      []Rule
	Thresholds Thresholds
	Observer   Observer

	ResolvePod func(namespace, workload string) string

	Budget int

	Now func() time.Time
}

// Engine evaluates rules on a schedule and reports the issues that stick.
type Engine struct {
	source     FamilySource
	gatherer   prometheus.Gatherer
	rules      []Rule
	limits     Thresholds
	observer   Observer
	resolvePod func(namespace, workload string) string
	budget     int
	now        func() time.Time

	previous Snapshot

	mu      sync.Mutex
	pending map[string]time.Time
	active  map[string]detector.Issue
	since   map[string]time.Time
	told    map[string]toldSeverity
	evicted map[string]evictedIssue
	causes  map[detector.IssueRef][]detector.Cause
	edges   []Edge

	issueActive   *prometheus.GaugeVec
	evaluations   prometheus.Counter
	evalFailures  prometheus.Counter
	transitions   *prometheus.CounterVec
	trackedActive prometheus.Gauge
	budgetDropped prometheus.Counter
	untriggerable prometheus.Counter
}

// toldSeverity is the severity the observer last heard for an active issue,
// and since when the issue has been below it.
type toldSeverity struct {
	severity   alerting.AlertSeverity
	easedSince time.Time
}

// evictedIssue is what is kept about an active issue that gave up its place
// and still fires.
type evictedIssue struct {
	issue detector.Issue
	since time.Time
	told  toldSeverity
}

// New builds an Engine and registers its metrics.
func New(opts Options) (*Engine, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Budget <= 0 {
		opts.Budget = DefaultBudget
	}
	if opts.Rules == nil {
		opts.Rules = Rules()
	}
	if opts.Thresholds.unset() {
		opts.Thresholds = DefaultThresholds()
	}

	e := &Engine{
		source:     opts.Source,
		gatherer:   opts.Gatherer,
		rules:      opts.Rules,
		limits:     opts.Thresholds,
		observer:   opts.Observer,
		resolvePod: opts.ResolvePod,
		budget:     opts.Budget,
		now:        opts.Now,
		pending:    map[string]time.Time{},
		active:     map[string]detector.Issue{},
		since:      map[string]time.Time{},
		told:       map[string]toldSeverity{},
		evicted:    map[string]evictedIssue{},

		issueActive: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "podtrace_issue_active",
			Help: "1 while a continuous inspection is firing for a subject, by issue id and severity. Deliberately a metric rather than a status condition: every agent would contend on the same object.",
		}, []string{"id", "namespace", "workload", "pod", "resource", "severity"}),

		evaluations: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "podtrace_inspections_evaluations_total",
			Help: "Rule evaluations completed. A flat counter means the inspection loop is not running.",
		}),

		evalFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "podtrace_inspections_failures_total",
			Help: "Evaluations that could not gather metrics. Inspections are blind while this rises.",
		}),

		transitions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "podtrace_inspections_transitions_total",
			Help: "Issue state changes, by id and transition. activated and escalated are what trigger a session; cleared is the recovery; evicted is a firing issue given up so another namespace's issue fits the budget; readmitted is one that got its place back while still firing.",
		}, []string{"id", "transition"}),

		trackedActive: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "podtrace_inspections_tracked_issues",
			Help: "Issue instances currently tracked, counted against the inspection budget.",
		}),

		budgetDropped: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "podtrace_inspections_dropped_total",
			Help: "Issue instances not tracked because the budget was full. Non-zero means some issues are going unreported.",
		}),

		untriggerable: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "podtrace_inspections_untriggerable_total",
			Help: "Activated issues for which no pod could be named, not even a replica of their workload, so they could be graphed but could not start a session. Non-zero means the metric-to-session loop is open.",
		}),
	}

	if opts.Registerer != nil {
		for _, c := range []prometheus.Collector{
			e.issueActive, e.evaluations, e.evalFailures, e.transitions,
			e.trackedActive, e.budgetDropped, e.untriggerable,
		} {
			if err := opts.Registerer.Register(c); err != nil {
				return nil, err
			}
		}
	}
	return e, nil
}

// Active returns the currently firing issues, ordered for stable output.
func (e *Engine) Active() []detector.Issue {
	active := e.ActiveIssues()
	out := make([]detector.Issue, 0, len(active))
	for _, a := range active {
		out = append(out, a.Issue)
	}
	return out
}

// ActiveIssue is a firing issue as of the latest evaluation, with the time
// it activated and its likely causes among the issues active with it.
type ActiveIssue struct {
	detector.Issue
	Since time.Time
}

// Edges returns the workload-to-Service calls the latest evaluation saw.
func (e *Engine) Edges() []Edge {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Edge(nil), e.edges...)
}

// ActiveIssues returns the firing issues as the latest evaluation saw them:
// their message and evidence are current, not those of the moment they
// activated. Safe to call while Evaluate runs.
func (e *Engine) ActiveIssues() []ActiveIssue {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]ActiveIssue, 0, len(e.active))
	for key, issue := range e.active {
		issue.Causes = e.causes[issue.Ref()]
		out = append(out, ActiveIssue{Issue: issue, Since: e.since[key]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}

// Evaluate runs one pass: gather, evaluate every rule, apply each rule's hold
// time, and report the transitions.
func (e *Engine) Evaluate() ([]detector.Issue, error) {
	now := e.now()

	var snapshot Snapshot
	var gatherErr error
	if e.source != nil {
		snapshot = TakeFrom(e.source, now)
	} else {
		snapshot, gatherErr = Take(e.gatherer, now)
		if gatherErr != nil {
			e.evalFailures.Inc()
			if snapshot.IsZero() {
				return nil, gatherErr
			}
		}
	}

	window := Window{Prev: e.previous, Cur: snapshot}
	e.previous = snapshot
	e.evaluations.Inc()

	firing := map[string]detector.Issue{}
	forDuration := map[string]time.Duration{}
	for _, rule := range e.rules {
		hold := e.limits.holdTimeFor(rule)
		for _, issue := range rule.Eval(window, e.limits) {
			key := issue.Key()
			forDuration[key] = hold
			if existing, ok := firing[key]; ok && alerting.SeverityLevel(existing.Severity) >= alerting.SeverityLevel(issue.Severity) {
				continue
			}
			firing[key] = issue
		}
	}

	e.mu.Lock()
	evicted := e.admit(firing, now)
	activated := e.applyHoldTime(firing, forDuration, now)
	cleared := e.clearResolved(firing)
	e.causes = localCauses(e.active)
	e.edges = Edges(window)
	for i := range activated {
		activated[i].Causes = e.causes[activated[i].Ref()]
	}
	e.trackedActive.Set(float64(len(e.active)))
	e.mu.Unlock()

	for i := range activated {
		e.namePod(&activated[i])
	}

	var notify []func()
	if e.observer != nil {
		for _, issue := range evicted {
			notify = append(notify, func() { e.observer.IssueEvicted(issue) })
		}
		for _, issue := range activated {
			notify = append(notify, func() { e.observer.IssueActivated(issue) })
		}
		for _, issue := range cleared {
			notify = append(notify, func() { e.observer.IssueCleared(issue) })
		}
	}

	for _, n := range notify {
		n()
	}
	return activated, gatherErr
}

// namePod gives an activated issue that names no pod a replica of its
// workload, the target a session needs, and counts the issue as untriggerable
// only when there is none.
func (e *Engine) namePod(issue *detector.Issue) {
	if issue.Subject.Pod == "" && e.resolvePod != nil && issue.Subject.Workload != "" {
		issue.Subject.Pod = e.resolvePod(issue.Subject.Namespace, issue.Subject.Workload)
	}
	if issue.Subject.Pod == "" {
		e.untriggerable.Inc()
	}
}

// applyHoldTime promotes conditions that have held long enough and keeps an
// active issue current.
func (e *Engine) applyHoldTime(firing map[string]detector.Issue, forDuration map[string]time.Duration, now time.Time) []detector.Issue {
	var activated []detector.Issue

	for _, key := range sortedIssueKeys(firing) {
		issue := firing[key]

		since, tracked := e.pending[key]
		if !tracked {
			continue
		}

		if now.Sub(since) < forDuration[key] {
			continue
		}

		if previous, ok := e.active[key]; ok {
			e.active[key] = issue
			if previous.Severity != issue.Severity {
				e.setInactive(previous)
				e.setActive(issue)
			}
			if !e.worsened(key, issue.Severity, forDuration[key], now) {
				continue
			}
			e.transitions.WithLabelValues(string(issue.ID), "escalated").Inc()
		} else if was, ok := e.evicted[key]; ok {
			delete(e.evicted, key)
			e.active[key] = issue
			e.since[key] = was.since
			e.told[key] = was.told
			e.setActive(issue)
			e.transitions.WithLabelValues(string(issue.ID), "readmitted").Inc()
			if !e.worsened(key, issue.Severity, forDuration[key], now) {
				continue
			}
			e.transitions.WithLabelValues(string(issue.ID), "escalated").Inc()
		} else {
			e.active[key] = issue
			e.since[key] = now
			e.told[key] = toldSeverity{severity: issue.Severity}
			e.setActive(issue)
			e.transitions.WithLabelValues(string(issue.ID), "activated").Inc()
		}

		activated = append(activated, issue)
	}
	return activated
}

// worsened reports whether an active issue is now more severe than the
// observer was told.
func (e *Engine) worsened(key string, severity alerting.AlertSeverity, hold time.Duration, now time.Time) bool {
	told := e.told[key]
	level, toldLevel := alerting.SeverityLevel(severity), alerting.SeverityLevel(told.severity)
	switch {
	case level > toldLevel:
		e.told[key] = toldSeverity{severity: severity}
		return true
	case level == toldLevel:
		told.easedSince = time.Time{}
	default:
		if told.easedSince.IsZero() {
			told.easedSince = now
		}
		if now.Sub(told.easedSince) >= hold {
			told = toldSeverity{severity: severity}
		}
	}
	e.told[key] = told
	return false
}

// forgetActive drops what is kept about an active issue.
func (e *Engine) forgetActive(key string) {
	delete(e.active, key)
	delete(e.since, key)
	delete(e.told, key)
}

// admit tracks the issue instances that start firing, within the budget, and
// returns the active ones that gave up their place.
func (e *Engine) admit(firing map[string]detector.Issue, now time.Time) []detector.Issue {
	var evicted []detector.Issue
	held := map[string]int{}
	for key := range e.pending {
		issue, still := firing[key]
		if !still {
			delete(e.pending, key)
			continue
		}
		held[issue.Subject.Namespace]++
	}
	byNamespace := map[string][]string{}
	for _, key := range sortedIssueKeys(firing) {
		if _, tracked := e.pending[key]; !tracked {
			ns := firing[key].Subject.Namespace
			byNamespace[ns] = append(byNamespace[ns], key)
		}
	}
	namespaces := map[string]bool{}
	for _, issue := range firing {
		namespaces[issue.Subject.Namespace] = true
	}
	share := max(e.budget/max(len(namespaces), 1), 1)

	for _, key := range interleaveByNamespace(byNamespace) {
		ns := firing[key].Subject.Namespace
		_, active := e.active[key]
		if !active && len(e.pending) >= e.budget {
			if held[ns] >= share {
				e.budgetDropped.Inc()
				continue
			}
			issue, wasActive, made := e.evictOverShare(firing, held, share)
			if !made {
				e.budgetDropped.Inc()
				continue
			}
			if wasActive {
				evicted = append(evicted, issue)
			}
		}
		e.pending[key] = now
		held[ns]++
	}
	return evicted
}

// interleaveByNamespace orders keys one namespace at a time, so a namespace
// with many new issues does not take every free place before the next one.
func interleaveByNamespace(byNamespace map[string][]string) []string {
	namespaces := make([]string, 0, len(byNamespace))
	total := 0
	for ns, keys := range byNamespace {
		namespaces = append(namespaces, ns)
		total += len(keys)
	}
	sort.Strings(namespaces)
	out := make([]string, 0, total)
	for round := 0; len(out) < total; round++ {
		for _, ns := range namespaces {
			if keys := byNamespace[ns]; round < len(keys) {
				out = append(out, keys[round])
			}
		}
	}
	return out
}

// evictOverShare stops tracking one issue of the namespace furthest over its
// fair share. It returns that issue when it was active, and whether a place
// was made.
func (e *Engine) evictOverShare(firing map[string]detector.Issue, held map[string]int, share int) (issue detector.Issue, active, made bool) {
	victim, most := "", share
	for ns, n := range held {
		if n > most || (n == most && n > share && ns < victim) {
			victim, most = ns, n
		}
	}
	if most <= share {
		return detector.Issue{}, false, false
	}

	chosen := ""
	for key, since := range e.pending {
		if firing[key].Subject.Namespace != victim {
			continue
		}
		if chosen == "" || e.evictsBefore(key, since, chosen) {
			chosen = key
		}
	}
	delete(e.pending, chosen)
	held[victim]--
	if issue, active = e.active[chosen]; active {
		if len(e.evicted) < e.budget {
			e.evicted[chosen] = evictedIssue{issue: issue, since: e.since[chosen], told: e.told[chosen]}
		}
		e.forgetActive(chosen)
		e.setInactive(issue)
		e.transitions.WithLabelValues(string(issue.ID), "evicted").Inc()
	}
	e.budgetDropped.Inc()
	return issue, active, true
}

// evictsBefore orders eviction candidates: pending before active, then the
// least severe, then the most recently tracked, then by key.
func (e *Engine) evictsBefore(key string, since time.Time, other string) bool {
	activeKey, keyIsActive := e.active[key]
	activeOther, otherIsActive := e.active[other]
	if keyIsActive != otherIsActive {
		return !keyIsActive
	}
	if keyIsActive {
		a, b := alerting.SeverityLevel(activeKey.Severity), alerting.SeverityLevel(activeOther.Severity)
		if a != b {
			return a < b
		}
	}
	if otherSince := e.pending[other]; !since.Equal(otherSince) {
		return since.After(otherSince)
	}
	return key > other
}

// clearResolved drops issues whose condition no longer holds and returns
// those the observer was told of, tracked or evicted.
func (e *Engine) clearResolved(firing map[string]detector.Issue) []detector.Issue {
	var cleared []detector.Issue
	for key := range e.pending {
		if _, still := firing[key]; !still {
			delete(e.pending, key)
		}
	}
	for _, key := range sortedIssueKeys(e.active) {
		if _, still := firing[key]; still {
			continue
		}
		issue := e.active[key]
		e.forgetActive(key)
		e.setInactive(issue)
		e.transitions.WithLabelValues(string(issue.ID), "cleared").Inc()
		cleared = append(cleared, issue)
	}
	for _, key := range slices.Sorted(maps.Keys(e.evicted)) {
		if _, still := firing[key]; still {
			continue
		}
		issue := e.evicted[key].issue
		delete(e.evicted, key)
		e.transitions.WithLabelValues(string(issue.ID), "cleared").Inc()
		cleared = append(cleared, issue)
	}
	return cleared
}

func (e *Engine) setActive(issue detector.Issue) {
	e.issueActive.WithLabelValues(gaugeLabels(issue)...).Set(1)
}

func (e *Engine) setInactive(issue detector.Issue) {
	e.issueActive.DeleteLabelValues(gaugeLabels(issue)...)
}

// gaugeLabels renders podtrace_issue_active's label values.
func gaugeLabels(issue detector.Issue) []string {
	return []string{
		string(issue.ID),
		issue.Subject.Namespace,
		issue.Subject.Workload,
		issue.Subject.Pod,
		issue.Subject.Resource,
		string(issue.Severity),
	}
}

func sortedIssueKeys(m map[string]detector.Issue) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

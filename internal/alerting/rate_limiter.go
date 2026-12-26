package alerting

import (
	"math"
	"sync"
	"time"
)

type RateLimiter struct {
	limit  int
	window time.Duration
	counts []admission
	mu     sync.Mutex
}

// admission is one alert let through the window.
type admission struct {
	at     time.Time
	shared bool
	holder string
}

// shareVerdict is what AllowSharing decided.
type shareVerdict int

const (
	shareAdmitted shareVerdict = iota
	shareExceeded
	shareCeilingFull
)

func NewRateLimiter(limitPerMinute int) *RateLimiter {
	return NewRateLimiterWithWindow(limitPerMinute, time.Minute)
}

// NewRateLimiterWithWindow allows the sliding window to be set explicitly.
func NewRateLimiterWithWindow(limit int, window time.Duration) *RateLimiter {
	return &RateLimiter{limit: limit, window: window}
}

func (rl *RateLimiter) Allow() bool {
	return rl.allowAt(time.Now())
}

func (rl *RateLimiter) allowAt(now time.Time) bool {
	return rl.allowKeepingAt(now, 0)
}

// AllowKeeping admits only while more than keep admissions of the window are
// still free, so the last keep stay available to callers of Allow.
func (rl *RateLimiter) AllowKeeping(keep int) bool {
	return rl.allowKeepingAt(time.Now(), keep)
}

func (rl *RateLimiter) allowKeepingAt(now time.Time, keep int) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.expire(now)
	if len(rl.counts) >= rl.limit-keep {
		return false
	}
	rl.counts = append(rl.counts, admission{at: now})
	return true
}

// AllowSharing admits holder only while it holds fewer admissions than are
// still free.
func (rl *RateLimiter) AllowSharing(holder string) shareVerdict {
	return rl.allowSharingAt(time.Now(), holder)
}

func (rl *RateLimiter) allowSharingAt(now time.Time, holder string) shareVerdict {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.expire(now)
	free := rl.limit - len(rl.counts)
	if free <= 0 {
		return shareCeilingFull
	}
	held := 0
	for _, a := range rl.counts {
		if a.shared && a.holder == holder {
			held++
		}
	}
	if held >= free {
		return shareExceeded
	}
	rl.counts = append(rl.counts, admission{at: now, shared: true, holder: holder})
	return shareAdmitted
}

// refund gives back the most recent admission, for an alert a later limit
// dropped before anything was sent.
func (rl *RateLimiter) refund() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if n := len(rl.counts); n > 0 {
		rl.counts = rl.counts[:n-1]
	}
}

// expire drops the admissions that have left the sliding window. The caller
// holds rl.mu.
func (rl *RateLimiter) expire(now time.Time) {
	cutoff := now.Add(-rl.window)
	kept := rl.counts[:0]
	for _, a := range rl.counts {
		if a.at.After(cutoff) {
			kept = append(kept, a)
		}
	}
	clear(rl.counts[len(kept):])
	rl.counts = kept
}

// idle reports whether no admission is still inside the window, so the
// limiter carries no state worth keeping.
func (rl *RateLimiter) idle(now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.expire(now)
	return len(rl.counts) == 0
}

func (rl *RateLimiter) Reset() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.counts = rl.counts[:0]
}

// NamespaceRateLimiter gives every namespace its own sliding-window budget,
// so one tenant's alert storm spends only that tenant's budget instead of
// silencing every other namespace on the node.
type NamespaceRateLimiter struct {
	limit       int
	window      time.Duration
	mu          sync.Mutex
	limiters    map[string]*RateLimiter
	lastCleanup time.Time
}

func NewNamespaceRateLimiter(limitPerMinute int) *NamespaceRateLimiter {
	return NewNamespaceRateLimiterWithWindow(limitPerMinute, time.Minute)
}

func NewNamespaceRateLimiterWithWindow(limit int, window time.Duration) *NamespaceRateLimiter {
	return &NamespaceRateLimiter{
		limit:    limit,
		window:   window,
		limiters: make(map[string]*RateLimiter),
	}
}

// Allow spends one admission from namespace's budget. Alerts with no
// namespace (the agent's own log alerts) share the "" budget.
func (n *NamespaceRateLimiter) Allow(namespace string) bool {
	return n.allowAt(namespace, time.Now())
}

// allowAt spends the admission under n.mu, so a cleanup cannot drop the
// limiter between finding it and spending from it.
func (n *NamespaceRateLimiter) allowAt(namespace string, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	limiter, ok := n.limiters[namespace]
	if !ok {
		if now.Sub(n.lastCleanup) >= n.window {
			n.dropIdleLocked(now)
		}
		limiter = NewRateLimiterWithWindow(n.limit, n.window)
		n.limiters[namespace] = limiter
	}
	return limiter.allowAt(now)
}

// Refund gives back the admission an alert from namespace just spent, when a
// later limit dropped that alert before anything was sent.
func (n *NamespaceRateLimiter) Refund(namespace string) {
	n.mu.Lock()
	limiter := n.limiters[namespace]
	n.mu.Unlock()
	if limiter != nil {
		limiter.refund()
	}
}

// Cleanup forgets namespaces whose window holds no admissions, so namespace
// churn cannot grow the map for the life of the agent.
func (n *NamespaceRateLimiter) Cleanup() {
	n.cleanupAt(time.Now())
}

func (n *NamespaceRateLimiter) cleanupAt(now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.dropIdleLocked(now)
}

// dropIdleLocked forgets every idle namespace. The caller holds n.mu.
func (n *NamespaceRateLimiter) dropIdleLocked(now time.Time) {
	n.lastCleanup = now
	for namespace, limiter := range n.limiters {
		if limiter.idle(now) {
			delete(n.limiters, namespace)
		}
	}
}

func (n *NamespaceRateLimiter) namespaces() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.limiters)
}

// issueEventBudgetFactor is how many times the recurring-alert budget one
// namespace's issue activations get for trigger Events.
const issueEventBudgetFactor = 5

// NewIssueEventRateLimiter is the per-namespace budget for the trigger Events
// issue activations write, given the budget recurring alerts have.
func NewIssueEventRateLimiter(recurringPerMinute int) *NamespaceRateLimiter {
	recurring := min(max(recurringPerMinute, 1), math.MaxInt/issueEventBudgetFactor)
	return NewNamespaceRateLimiter(recurring * issueEventBudgetFactor)
}

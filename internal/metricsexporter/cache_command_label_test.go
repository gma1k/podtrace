package metricsexporter

import (
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"

	"github.com/gma1k/podtrace/internal/events"
)

func labelValues(t *testing.T, c prometheus.Collector, label, namespace string) []string {
	t.Helper()
	ch := make(chan prometheus.Metric, 64)
	go func() {
		c.Collect(ch)
		close(ch)
	}()
	var values []string
	for m := range ch {
		var out dto.Metric
		if err := m.Write(&out); err != nil {
			t.Fatalf("write metric: %v", err)
		}
		var value, ns string
		for _, lp := range out.GetLabel() {
			switch lp.GetName() {
			case label:
				value = lp.GetValue()
			case "namespace":
				ns = lp.GetValue()
			}
		}
		if ns == namespace {
			values = append(values, value)
		}
	}
	return values
}

func TestCacheLabelsKeepOnlyTheCommandWord(t *testing.T) {
	ctx := map[string]interface{}{"namespace": "cache-label-ns"}
	HandleEventWithContext(&events.Event{Type: events.EventMemcachedCmd, LatencyNS: 1000, Details: "get memc.sess.key.0f3a9c"}, ctx)
	HandleEventWithContext(&events.Event{Type: events.EventRedisCmd, LatencyNS: 1000, Details: "GET session:0f3a9c"}, ctx)

	for _, tc := range []struct {
		collector prometheus.Collector
		label     string
		want      string
	}{
		{memcachedLatencyHistogram, "operation", "get"},
		{redisLatencyHistogram, "command", "GET"},
	} {
		values := labelValues(t, tc.collector, tc.label, "cache-label-ns")
		if len(values) != 1 || values[0] != tc.want {
			t.Errorf("%s labels = %q, want only %q", tc.label, values, tc.want)
		}
		for _, v := range values {
			if strings.Contains(v, "0f3a9c") {
				t.Errorf("session identifier leaked into label %s=%q", tc.label, v)
			}
		}
	}
}

func TestOneTenantCannotExhaustAnotherTenantsCacheLabels(t *testing.T) {
	saved := commandCardinality
	commandCardinality = newNamespacedLabelLimiter(1, 100)
	t.Cleanup(func() { commandCardinality = saved })

	HandleEventWithContext(&events.Event{Type: events.EventRedisCmd, LatencyNS: 1000, Details: "FLOOD1"}, map[string]interface{}{"namespace": "noisy-tenant-ns"})
	HandleEventWithContext(&events.Event{Type: events.EventRedisCmd, LatencyNS: 1000, Details: "FLOOD2"}, map[string]interface{}{"namespace": "noisy-tenant-ns"})
	HandleEventWithContext(&events.Event{Type: events.EventRedisCmd, LatencyNS: 1000, Details: "GET"}, map[string]interface{}{"namespace": "quiet-tenant-ns"})

	if got := labelValues(t, redisLatencyHistogram, "command", "noisy-tenant-ns"); !slices.Contains(got, "other") {
		t.Fatalf("noisy tenant labels = %q, want its own excess folded into other", got)
	}
	if got := labelValues(t, redisLatencyHistogram, "command", "quiet-tenant-ns"); len(got) != 1 || got[0] != "GET" {
		t.Errorf("quiet tenant labels = %q; another namespace's commands must not use up its budget", got)
	}
}

func TestMemcachedOperationsHaveTheirOwnLabelBudget(t *testing.T) {
	saved := commandCardinality
	commandCardinality = newNamespacedLabelLimiter(1, 100)
	t.Cleanup(func() { commandCardinality = saved })
	commandCardinality.bound("cache-budget-ns", "FLOOD")

	ctx := map[string]interface{}{"namespace": "cache-budget-ns"}
	HandleEventWithContext(&events.Event{Type: events.EventRedisCmd, LatencyNS: 1000, Details: "GET"}, ctx)
	HandleEventWithContext(&events.Event{Type: events.EventMemcachedCmd, LatencyNS: 1000, Details: "delete"}, ctx)

	if got := labelValues(t, redisLatencyHistogram, "command", "cache-budget-ns"); len(got) != 1 || got[0] != "other" {
		t.Fatalf("redis labels = %q, want the exhausted limiter to fold into other", got)
	}
	if got := labelValues(t, memcachedLatencyHistogram, "operation", "cache-budget-ns"); len(got) != 1 || got[0] != "delete" {
		t.Errorf("memcached labels = %q; redis commands must not exhaust memcached's label budget", got)
	}
}

func TestNamespacedLabelLimiterHoldsATotalCap(t *testing.T) {
	l := newNamespacedLabelLimiter(10, 2)
	if got := l.bound("a", "GET"); got != "GET" {
		t.Fatalf("first value = %q", got)
	}
	if got := l.bound("b", "SET"); got != "SET" {
		t.Fatalf("second value = %q", got)
	}
	if got := l.bound("c", "DEL"); got != "other" {
		t.Errorf("value past the total cap = %q, want other", got)
	}
	if got := l.bound("a", "GET"); got != "GET" {
		t.Errorf("an admitted value must stay admitted, got %q", got)
	}
	if got := l.bound("a", ""); got != "" {
		t.Errorf("empty value = %q, want it passed through", got)
	}
	if got := l.bound("a", "GET\xff"); got != "other" {
		t.Errorf("invalid UTF-8 past the cap = %q, want other", got)
	}
}

func TestMemcachedMissesAreCountedNotFailed(t *testing.T) {
	ctx := map[string]interface{}{"namespace": "memcached-miss-ns"}
	miss := &events.Event{Type: events.EventMemcachedCmd, LatencyNS: 1000, Details: "get", TCPState: events.MemcachedMissBit, ProcessName: "php-fpm"}
	if miss.IsError() {
		t.Fatal("a miss must not count as an error")
	}
	HandleEventWithContext(miss, ctx)
	HandleEventWithContext(&events.Event{Type: events.EventMemcachedCmd, LatencyNS: 1000, Details: "get", ProcessName: "php-fpm"}, ctx)

	if got := testutil.ToFloat64(memcachedMissesCounter.WithLabelValues("get", "php-fpm", "memcached-miss-ns")); got != 1 {
		t.Errorf("misses = %v, want 1 (the hit must not count)", got)
	}
}

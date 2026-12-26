# Alerting Guide

Podtrace includes alerting system that sends real-time notifications when critical issues are detected. This guide covers how to configure and use the alerting feature.

## Overview

The alerting system monitors:
- **Resource Limits**: CPU, Memory, and I/O utilization violations (≥80% warning, ≥90% critical, ≥95% emergency)
- **Error Rates**: High connection failure rates and network issues
- **Exporter Failures**: OTLP, Jaeger, and Splunk export failures
- **Fatal Errors**: Application crashes and critical system errors
- **Diagnostic Issues**: Problems detected during diagnostic analysis

## In-cluster agents

On a cluster the operator sets the agents' alerting from the TracerConfig.
A webhook URL from Slack, PagerDuty or similar is itself a credential, so
keep it in a Secret in the fleet's system namespace rather than in
`webhookURL`, which anyone who can read the TracerConfig or the agent
DaemonSet can see:

```bash
kubectl -n podtrace-system create secret generic podtrace-alert-webhook \
  --from-literal=url=https://hooks.slack.com/services/YOUR/WEBHOOK/URL
helm upgrade podtrace deploy/charts/podtrace -n podtrace-system --reuse-values \
  --set agent.alerting.enabled=true \
  --set agent.alerting.webhookURLSecretRef.name=podtrace-alert-webhook
```

This sets `spec.agent.alerting.webhookURLSecretRef: {name, key}` (key
defaults to `url` in the chart); set at most one of it and `webhookURL`.
The agents read the URL from the Secret through their environment, once at
start. The operator watches the Secret and stamps a hash of the URL on the
agent pod template, so creating or rotating it rolls the agents onto the new
value. A missing Secret or key never stops the agents: they keep tracing
without the webhook, and the TracerConfig's `Reconciled` condition names the
problem until the Secret appears.

The severity floor and the rate limits below are set on the same block:

```bash
helm upgrade podtrace deploy/charts/podtrace -n podtrace-system --reuse-values \
  --set agent.alerting.minSeverity=critical \
  --set agent.alerting.rateLimitPerMinute=20 \
  --set agent.alerting.nodeRateLimitPerMinute=120
```

| TracerConfig field | Agent variable | Default |
|--------------------|----------------|---------|
| `spec.agent.alerting.minSeverity` | `PODTRACE_ALERT_MIN_SEVERITY` | `warning` |
| `spec.agent.alerting.rateLimitPerMinute` | `PODTRACE_ALERT_RATE_LIMIT` | `10` |
| `spec.agent.alerting.nodeRateLimitPerMinute` | `PODTRACE_ALERT_NODE_RATE_LIMIT` | `60` |

The operator renders them onto the agent DaemonSet, so they take effect on the
next agent rollout. An unset field keeps the agent default. The API server
refuses a floor that is not a severity and a budget outside 1 to 10000.

## Quick Start

Alerting is disabled by default. Pick a channel below, set the variables, and run Podtrace — alerts fire automatically when issues are detected.

```bash
# Webhook
export PODTRACE_ALERTING_ENABLED=true
export PODTRACE_ALERT_WEBHOOK_URL=https://alerts.example.com/webhook
./bin/podtrace -n production my-pod

# Slack
export PODTRACE_ALERTING_ENABLED=true
export PODTRACE_ALERT_SLACK_WEBHOOK_URL=https://hooks.slack.com/services/YOUR/WEBHOOK/URL
export PODTRACE_ALERT_SLACK_CHANNEL="#alerts"
./bin/podtrace -n production my-pod

# Splunk HEC (reuses the tracing Splunk config)
export PODTRACE_ALERTING_ENABLED=true
export PODTRACE_ALERT_SPLUNK_ENABLED=true
./bin/podtrace -n production my-pod
```

Multiple channels can be active at the same time — set all relevant variables before running.

## Configuration

### Basic Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `PODTRACE_ALERTING_ENABLED` | `false` | Enable/disable alerting system |
| `PODTRACE_ALERT_MIN_SEVERITY` | `warning` | Minimum severity sent to the webhook, Slack and Splunk receivers (fatal, critical, error, warning). Trigger Events are written at every severity |

### Webhook Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `PODTRACE_ALERT_WEBHOOK_URL` | (empty) | Webhook URL for generic HTTP alerts |


### Slack Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `PODTRACE_ALERT_SLACK_WEBHOOK_URL` | (empty) | Slack webhook URL |
| `PODTRACE_ALERT_SLACK_CHANNEL` | `#alerts` | Slack channel to send alerts to |


### Splunk Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `PODTRACE_ALERT_SPLUNK_ENABLED` | `false` | Enable Splunk alerting |
| `PODTRACE_SPLUNK_ENDPOINT` | (from tracing config) | Splunk HEC endpoint |
| `PODTRACE_SPLUNK_TOKEN` | (from tracing config) | Splunk HEC token |

**Note**: Splunk alerts use the same endpoint as tracing but with `sourcetype=Podtrace:alert` instead of `Podtrace:trace`.

### Advanced Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `PODTRACE_ALERT_DEDUP_WINDOW` | `5m` | Time window for alert deduplication |
| `PODTRACE_ALERT_RATE_LIMIT` | `10` | Maximum alerts per minute, per namespace, for the external receivers and, as a separate budget, for trigger Events |
| `PODTRACE_ALERT_NODE_RATE_LIMIT` | `60` | Maximum alerts per minute one node sends to the webhook, Slack and Splunk receivers combined |
| `PODTRACE_ALERT_HTTP_TIMEOUT` | `10s` | HTTP request timeout |
| `PODTRACE_ALERT_MAX_RETRIES` | `3` | Maximum retry attempts for failed sends |
| `PODTRACE_ALERT_MAX_PAYLOAD_SIZE` | `1048576` | Maximum payload size in bytes (1MB) |

## Alert Severity Levels

Alerts are categorized by severity:

- **Fatal**: Application crashes, system failures requiring immediate attention
- **Critical**: Resource exhaustion (≥90%), emergency conditions (≥95%)
- **Error**: General errors and issues
- **Warning**: Resource warnings (≥80%), high error rates, exporter failures

From most to least severe: fatal, critical, error, warning. A floor admits its
own level and everything above it, so the default `warning` sends all four.

Filter alerts by severity using `PODTRACE_ALERT_MIN_SEVERITY`:

The floor applies to the webhook, Slack and Splunk receivers. The Kubernetes
Event that a `PodTraceSchedule` triggers on is written at every severity, and
each schedule's own `trigger.sources[].minSeverity` decides which of those
Events start a session. Raising the floor to cut receiver noise therefore never
stops a schedule that asks for warnings.

```bash
# Only alert on critical and fatal issues
export PODTRACE_ALERT_MIN_SEVERITY=critical

# Alert on all issues (warning and above)
export PODTRACE_ALERT_MIN_SEVERITY=warning
```

## Alert Types

### Resource Limit Alerts

Triggered when resource utilization exceeds thresholds:

- **Warning**: ≥80% utilization
- **Critical**: ≥90% utilization
- **Emergency**: ≥95% utilization

**Example Alert**:
```json
{
  "severity": "critical",
  "title": "Resource Limit Critical",
  "message": "Memory utilization: 92% (limit: 500000000 bytes, usage: 460000000 bytes)",
  "source": "resource_monitor",
  "context": {
    "resource_type": "memory",
    "utilization_percent": 92.0,
    "usage_bytes": 460000000,
    "limit_bytes": 500000000
  },
  "recommendations": [
    "Check for memory leaks",
    "Review memory limits",
    "Consider scaling up pod resources"
  ]
}
```

### Error Rate Alerts

Triggered when connection failure rates exceed thresholds:

**Example Alert**:
```json
{
  "severity": "warning",
  "title": "High Connection Failure Rate",
  "message": "Connection failure rate: 15.2% (threshold: 10%)",
  "source": "error_detector",
  "context": {
    "error_count": 45,
    "total_connections": 296,
    "error_rate_percent": 15.2
  },
  "recommendations": [
    "Check network connectivity",
    "Review target service health",
    "Check DNS resolution"
  ]
}
```

### Exporter Failure Alerts

Triggered when trace exporters fail to send data:

**Example Alert**:
```json
{
  "severity": "warning",
  "title": "OTLP Exporter Failure",
  "message": "Failed to export traces to OTLP: connection refused",
  "source": "exporter",
  "context": {
    "exporter": "otlp",
    "endpoint": "http://otel-collector:4318",
    "error": "connection refused"
  },
  "recommendations": [
    "Check OTLP endpoint connectivity",
    "Verify endpoint configuration",
    "Check network connectivity"
  ]
}
```

### Fatal Error Alerts

Triggered when fatal errors occur:

**Example Alert**:
```json
{
  "severity": "fatal",
  "title": "Podtrace Fatal Error",
  "message": "Failed to attach eBPF program to cgroup",
  "source": "logger",
  "context": {
    "cgroup_path": "/sys/fs/cgroup/kubepods/...",
    "error": "permission denied"
  },
  "recommendations": [
    "Check CAP_SYS_ADMIN capability",
    "Verify cgroup path exists",
    "Check Podtrace permissions"
  ]
}
```

## Alert Deduplication

The alerting system automatically deduplicates alerts to prevent alert storms. If the same alert (same severity, source, pod, namespace, and title) is sent within the deduplication window, it will be suppressed. Alerts raised from Podtrace's own log messages (source `logger`) share one title per level, so their message is part of the identity too: a repeated warning is suppressed, but it never hides a different one.

Configure the deduplication window:

```bash
export PODTRACE_ALERT_DEDUP_WINDOW=5m
```

## Rate Limiting

Rate limiting prevents overwhelming notification systems and the Kubernetes
API server. Alerts travel two lanes, each with its own deduplication and
budgets, so a limit on one lane never drops an alert from the other:

- **External receivers, per namespace** (`rateLimitPerMinute`, default 10 a
  minute). Every namespace has its own budget, so an alert storm in one
  namespace never silences another's. Agent alerts with no namespace share one
  budget.
- **External receivers, per node** (`nodeRateLimitPerMinute`, default 60 a
  minute). Caps what one node sends to the webhook, Slack and Splunk receivers
  together. An alert this ceiling drops gives its namespace's budget back, so
  one namespace's storm filling the ceiling never spends another's budget.
- **Trigger Events, per namespace** (`rateLimitPerMinute`, a separate budget of
  the same size). Caps the Kubernetes Events one namespace's alerts write. The
  node ceiling does not apply, so one namespace can never stop another's
  sessions.

An issue activation from [Continuous Inspections](continuous-inspections.md)
uses neither per-namespace budget. It is raised once per activation, after the
rule's hold time, and never repeated, so a namespace's storm of recurring
resource alerts would otherwise spend the budget first and leave the issue
unseen in Slack and its schedule unfired until it clears and fires again.
Issue activations are still deduplicated, and have limits of their own:

- **External receivers.** They count against the node ceiling, shared out by
  namespace: a namespace's issue activation is sent only while that namespace
  holds fewer places in the last minute than are still free. At the default of
  60, one namespace's flapping issues stop at 30, a second namespace's at 15,
  and a namespace that has sent nothing gets its first one through as long as
  any place is left. If one namespace legitimately raises more, increase
  `nodeRateLimitPerMinute`.
- **Trigger Events.** Each namespace has an issue budget of five times
  `rateLimitPerMinute`, 50 a minute at the default, that recurring alerts never
  spend. It applies with alerting off too, when issues still write Events.

Recurring alerts may fill only nine tenths of the node ceiling (all of it below
10), so the last tenth, 6 a minute at the default, stays free for issue
activations: a recurring alert is tried again on its next occurrence, an issue
activation never is.

Every dropped occurrence is counted in
`podtrace_agent_alerts_rate_limited_total{reason}`, where `reason` is
`namespace_rate_limit`, `node_rate_limit` or `issue_node_share` (an issue
activation over its namespace's share of the node ceiling) for the external
receivers, or `event_namespace_rate_limit` or `event_issue_rate_limit` for
trigger Events. `event_duplicate` counts a
trigger Event the agent did not write because the same alert, on the same pod,
container and resource (cpu or memory saturation are separate), was written in
the last 30 seconds. A dropped alert is not
suppressed: it is tried again the next time it occurs, which for an issue is
when it clears and fires again, or worsens. During a sustained
storm the counter therefore climbs with every occurrence, so read its rate,
not its value, as the size of the storm.

Configure rate limiting:

```bash
export PODTRACE_ALERT_RATE_LIMIT=20
```

## Retry Logic

Failed alert deliveries are automatically retried with exponential backoff:

- Initial retry: 1 second
- Second retry: 2 seconds
- Third retry: 4 seconds
- Maximum backoff: 30 seconds

Configure retries:

```bash
export PODTRACE_ALERT_MAX_RETRIES=5
```

## Examples

### Complete Webhook Setup

```bash
export PODTRACE_ALERTING_ENABLED=true
export PODTRACE_ALERT_WEBHOOK_URL=https://alerts.example.com/webhook
export PODTRACE_ALERT_MIN_SEVERITY=warning
export PODTRACE_ALERT_DEDUP_WINDOW=5m
export PODTRACE_ALERT_RATE_LIMIT=10

./bin/podtrace -n production my-pod
```

### Complete Slack Setup

```bash
export PODTRACE_ALERTING_ENABLED=true
export PODTRACE_ALERT_SLACK_WEBHOOK_URL=https://hooks.slack.com/services/YOUR/WEBHOOK/URL
export PODTRACE_ALERT_SLACK_CHANNEL="#Podtrace-alerts"
export PODTRACE_ALERT_MIN_SEVERITY=critical

./bin/podtrace -n production my-pod
```

### Splunk Alerts (Reusing Existing Config)

```bash
export PODTRACE_ALERTING_ENABLED=true
export PODTRACE_ALERT_SPLUNK_ENABLED=true
export PODTRACE_SPLUNK_ENDPOINT=https://splunk.example.com:8088/services/collector
export PODTRACE_SPLUNK_TOKEN=your-token-here

./bin/podtrace -n production my-pod
```

### Multi-Channel Setup

You can enable multiple channels simultaneously:

```bash
export PODTRACE_ALERTING_ENABLED=true
export PODTRACE_ALERT_WEBHOOK_URL=https://pagerduty.example.com/webhook
export PODTRACE_ALERT_SLACK_WEBHOOK_URL=https://hooks.slack.com/services/YOUR/WEBHOOK/URL
export PODTRACE_ALERT_SLACK_CHANNEL="#alerts"
export PODTRACE_ALERT_SPLUNK_ENABLED=true

./bin/podtrace -n production my-pod
```

## Integration Examples

### PagerDuty Integration

```bash
export PODTRACE_ALERTING_ENABLED=true
export PODTRACE_ALERT_WEBHOOK_URL=https://events.pagerduty.com/v2/enqueue
export PODTRACE_ALERT_MIN_SEVERITY=critical
```

Configure PagerDuty to accept the webhook payload format.

### Opsgenie Integration

```bash
export PODTRACE_ALERTING_ENABLED=true
export PODTRACE_ALERT_WEBHOOK_URL=https://api.opsgenie.com/v1/json/Podtrace
export PODTRACE_ALERT_MIN_SEVERITY=warning
```

### Custom Alerting System

```bash
export PODTRACE_ALERTING_ENABLED=true
export PODTRACE_ALERT_WEBHOOK_URL=https://your-alerting-system.com/webhook
export PODTRACE_ALERT_HTTP_TIMEOUT=15s
export PODTRACE_ALERT_MAX_RETRIES=5
```

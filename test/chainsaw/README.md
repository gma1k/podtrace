# Chainsaw e2e suite

End-to-end tests for the podtrace operator, expressed as
[Chainsaw](https://kyverno.github.io/chainsaw/) test cases. Each
sub-directory under [`tests/`](tests/) is one test scenario; each is
independently runnable.

## Prerequisites

- A kind cluster as the current kube context. `make chainsaw` refuses any
  context whose name does not start with `kind-` or whose API server is not
  on this machine, and runs the suite with
  `KUBECONFIG` pinned to that one context, so switching contexts in another
  shell mid-run cannot redirect it. Set `PODTRACE_E2E_CONTEXT=<context>` to
  run against a context that is not kind.
- Image `ghcr.io/gma1k/podtrace:dev` loaded into the cluster
  (`make docker-build IMAGE_TAG=dev && kind load docker-image …`).
- The operator already installed via Helm with the chart-rendered
  defaults (the smoke script `test/e2e/kind-smoke.sh` does this).
- `chainsaw` CLI on `$PATH`. Install:

  ```bash
  make chainsaw-tools   # installs the version CI uses (CHAINSAW_VERSION in the Makefile)
  ```

## Running

```bash
# Run the full suite
make chainsaw

# Run one test, with the same kind-only guard
test/e2e/with-kind-context.sh \
  chainsaw test --test-dir test/chainsaw/tests/session-cr-lifecycle

# Pass-through args
test/e2e/with-kind-context.sh \
  chainsaw test --test-dir test/chainsaw/tests --include-test-regex 'session.*'
```

Each test starts from a clean state by creating its own namespace.
Timeouts are conservative — a slow kind cluster can take 90s+ for the
session lifecycle test to complete.

## Tests

| Test | What it covers |
|---|---|
| [agent-restart-resilience](tests/agent-restart-resilience) | Restart the agent DaemonSet; existing CRs stay healthy and per-node status reappears. **Control-plane only** — does not assert event continuity. |
| [applicationtrace-lifecycle](tests/applicationtrace-lifecycle) | `ApplicationTrace` generates and owns one `PodTrace` with the union of its selectors; deleting it removes the child. |
| [btf-file-mode](tests/btf-file-mode) | **Serial.** `btfMode: file` loads the supplied BTF blob, an agent given an unloadable blob logs `btf_unavailable` and stays unready, and a missing ConfigMap is named on the CR. |
| [continuous-cr-lifecycle](tests/continuous-cr-lifecycle) | `PodTrace` CR create / update filters / delete cleanly. Asserts the bundle ConfigMap and Secret in `podtrace-system` and their finalizer cleanup. |
| [continuous-inspections](tests/continuous-inspections) | **Serial.** An inspection rule fires on the agent's own metrics, shows as `podtrace_issue_active`, writes a Kubernetes Event, and clears. |
| [cross-version-roundtrip](tests/cross-version-roundtrip) | A `PodTrace` survives being read and written through every served API version unchanged. |
| [dns-capture](tests/dns-capture) | DNS capture from the packet path for a musl workload that never calls glibc. |
| [dns-failures](tests/dns-failures) | **Serial.** Lookups without an answer raise `dns.failure_rate`; NXDOMAIN answers raise nothing. |
| [exporter-credential-rotation](tests/exporter-credential-rotation) | Update an upstream `ExporterConfig` Secret; operator refreshes the bundle Secret in `podtrace-system`. **Control-plane only** — does not assert delivery to a real receiver. |
| [exporter-degraded-surface](tests/exporter-degraded-surface) | An exporter the agent cannot build shows as `Degraded=True` with reason `ExporterBuildFailed`. |
| [exporter-non-otlp](tests/exporter-non-otlp) | Jaeger, Datadog and Splunk exporters are built and report Ready. |
| [exporterconfig-status](tests/exporterconfig-status) | `ExporterConfig` status follows its Secrets and the CRs that reference it. |
| [h2-capture](tests/h2-capture) | HTTP/2 endpoints over h2c and TLS, decoded without instrumentation. |
| [h3-adapter-capture](tests/h3-adapter-capture) | HTTP/3 client requests and response status through libnghttp3 (curl). |
| [h3-nghttp3-server](tests/h3-nghttp3-server) | HTTP/3 requests on the server side through libnghttp3, joined with the CPU profile. |
| [http-capture](tests/http-capture) | HTTP/1.x requests read from plain sockets, with method, path and status in the report. |
| [kernel-aggregation](tests/kernel-aggregation) | **Serial.** Metrics and service-map edges come from the in-kernel aggregation map, and a `PodTrace` switches the event stream back on. |
| [metrics-plane](tests/metrics-plane) | **Serial.** Every pod gets workload metrics with no `PodTrace`; excluded namespaces get none; turning it off removes the series. |
| [multi-cr-shared-agent](tests/multi-cr-shared-agent) | Two `PodTrace` CRs targeting the same pods share one agent per node; both report Ready on the same nodes. |
| [multi-tracerconfig-fleets](tests/multi-tracerconfig-fleets) | **Serial.** A second `TracerConfig` gets its own agent fleet, and an overlap is reported as `Conflict`. |
| [namespace-selector](tests/namespace-selector) | Cross-namespace targeting reaches only namespaces that consent. |
| [objectstore-upload](tests/objectstore-upload) | **Serial.** Session reports are uploaded to an S3-compatible store. |
| [otlp-metrics-push](tests/otlp-metrics-push) | **Serial.** The metrics plane is pushed over OTLP in the shape a backend expects, and stops when switched off while spans continue. |
| [policy-wiring-e2e](tests/policy-wiring-e2e) | Filters, sample percent and thresholds reach the bundle and `status.policy` unchanged. |
| [psa-enforcement](tests/psa-enforcement) | PSA `enforce: privileged` admits agent pods in `podtrace-system` and rejects equivalent pod specs in a `restricted` namespace. |
| [resource-alert](tests/resource-alert) | **Serial.** Two CPU-burning pods under a 100m limit plus a mock webhook receiver. Enables agent alerting on the default `TracerConfig`, then asserts the per-cgroup resource monitors + in-kernel CPU sampler deliver a **distinct** `Resource Limit` alert for **each** pod's cgroup (multi-cgroup + per-cgroup dedup). |
| [schedule-cr-lifecycle](tests/schedule-cr-lifecycle) | `PodTraceSchedule` fires a child `PodTraceSession` on a per-minute cron; verifies `status.lastScheduleTime`, ownership via `podtrace.io/schedule` label, and that `spec.suspend=true` halts further fires. |
| [session-cr-lifecycle](tests/session-cr-lifecycle) | `PodTraceSession` runs a real eBPF diagnose, reaches `Completed`, populates `status.summary`, the per-Job event counts and the `reportRef` ConfigMap. |
| [session-fleet-redaction](tests/session-fleet-redaction) | **Serial.** A session on another node pool runs under that pool's `TracerConfig`, including its redaction settings. |
| [tracerconfig-schema-defaults](tests/tracerconfig-schema-defaults) | A `TracerConfig` written by hand gets the same defaults a chart install gets. |
| [trigger-flight-recorder](tests/trigger-flight-recorder) | **Serial.** A triggered `PodTraceSchedule` starts a session for the pod that raised an alert. |
| [usdt-capture](tests/usdt-capture) | USDT probes of a C workload are found, attached and counted. |

## Notes

The production agent runs the real eBPF backend by default (`--backend
real`); `NoopBackend` is only the dev/kind-smoke mode (`--backend noop`),
which skips kernel attachment to exercise the control plane alone.

- **agent-restart-resilience** — control-plane scoped *by choice*: it
  asserts CRs stay Ready, per-node status reappears, bundles stay
  mounted, and finalizers don't trigger spurious cleanup across a
  DaemonSet restart. It deliberately does not compare pre/post event
  counts (that would make the test timing-sensitive), not because the
  agent can't trace.
- **exporter-credential-rotation** — without a mock OTLP receiver it
  asserts the operator's refresh path (upstream Secret edit → bundle
  Secret in `podtrace-system` carries the new credential), not delivery
  to a receiver.

Resource-limit **alerting** is delivered by the continuous agent path,
where the per-cgroup `ResourceMonitor` runs; `resource-alert` exercises
it end-to-end through a webhook receiver. One-shot `PodTraceSession`
diagnostics capture resource *events* but do not run the continuous
monitor, so they do not deliver threshold alerts — that is intentional
(sessions are point-in-time; alerting is a steady-state concern).

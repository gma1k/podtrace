# Usage Guide

> This guide covers the standalone CLI binary. For declarative,
> Kubernetes-native tracing via Custom Resources (continuous
> `PodTrace` or bounded `PodTraceSession`), see:
>
> - **[Operator overview](operator.md)** — architecture and helm install
> - **[PodTrace CR](crd-podtrace.md)** — continuous tracing
> - **[PodTraceSession CR](crd-podtracesession.md)** — bounded diagnose
> - **[Migration guide](migration.md)** — translating CLI invocations to CRs
>
> The CLI and the operator are not mutually exclusive — the operator
> runs the same binary internally for session Jobs.

## Basic Usage

### Real-time Tracing

Trace a pod in real-time with periodic diagnostic updates:

```bash
./bin/podtrace -n <namespace> <pod-name>
```

Example:
```bash
./bin/podtrace -n production my-app-pod
```

This will:
- Resolve the pod and find its container
- Attach eBPF programs to trace system calls
- Display real-time diagnostic reports every 5 seconds
- Show events as they occur

Press `Ctrl+C` to stop and see the final diagnostic report.

### Diagnose Mode

Collect events for a specified duration and generate a comprehensive report:

```bash
./bin/podtrace -n <namespace> <pod-name> --diagnose <duration>
```

Duration format: `10s`, `5m`, `1h`, etc.

Example:
```bash
./bin/podtrace -n production my-app-pod --diagnose 30s
```

This will:
- Collect events for 30 seconds
- Generate a detailed diagnostic report
- Exit automatically when done

## Command Line Options

```
Usage: ./bin/podtrace -n <namespace> <pod-name> [flags]

Flags:
  -n, --namespace string        Kubernetes namespace (defaults to the current kubeconfig context's namespace, then "default")
      --namespaces string       Comma-separated namespaces for multi-pod tracing
      --pods string             Comma-separated pod references (pod or namespace/pod)
      --pod-selector string     Label selector for target pods
      --all-in-namespace[=true|false]  Trace all pods in --namespace (or all --namespaces)
      --diagnose string         Run in diagnose mode for the specified duration (e.g., 10s, 5m)
      --metrics[=true|false]    Enable Prometheus metrics server
      --export string           Export format for diagnose report (json, csv)
      --filter string           Filter events by type (dns,net,fs,cpu,proc,crypto)
      --container string        Container name to trace (default: all containers of the pod)
      --error-threshold float   Error rate threshold percentage for issue detection (default: 10.0)
      --rtt-threshold float     RTT spike threshold in milliseconds (default: 100.0)
      --fs-threshold float      File system slow operation threshold in milliseconds (default: 10.0)
```

For multi-pod and cross-namespace examples, see [Multi-Pod Tracing](multi-pod-tracing.md).

### Alerting Configuration

Alerting is configured via environment variables (not command-line flags). See the [Alerting Guide](alerting.md) for complete configuration options.

**Quick Example**:
```bash
export PODTRACE_ALERTING_ENABLED=true
export PODTRACE_ALERT_WEBHOOK_URL=https://alerts.example.com/webhook
./bin/podtrace -n production my-pod
```

### Event Filtering

Use `--filter` to focus on specific event types:
- `dns`: DNS lookup events
- `net`: Network events (TCP, UDP, connections)
- `fs`: Regular-file operations (read, write, fsync, open, close, unlink, rename); a read, write or fsync becomes an event at 1ms or longer, and the report counts the faster ones too
- `cpu`: CPU scheduling events
- `proc`: Process lifecycle events (exec, fork, open, close)

Examples:
```bash
# Only show network events
./bin/podtrace -n production my-pod --filter net

# Show both network and process events
./bin/podtrace -n production my-pod --filter net,proc
```

## Real-time Mode Output

Real-time mode displays:
- Periodic diagnostic summaries (every 5 seconds)
- Event counts and statistics
- Top processes by activity
- Performance metrics

The display updates in place, showing the latest 5-second window.

## Diagnose Mode Report

The diagnose report includes:

### Summary Statistics
- Total events collected
- Events per second
- Collection period

### TCP Statistics
- Send and receive operation counts
- RTT (Round-Trip Time) analysis
- RTT spikes (>100ms)
- Error rates

### Connection Statistics
- Total connections and rate
- Connection latency (avg, max, percentiles)
- Failed connections and error breakdown
- Unanswered connections: the application closed the socket before any reply
  came, which is how a firewall or NetworkPolicy dropping the traffic looks
  to a client with a short timeout. The losing side of an IPv4/IPv6 race looks
  the same, so these are not counted as failures
- Top connection targets

### File System Statistics
- Read, write, and fsync operation counts
- Operation latencies (avg, max, percentiles)
- Slow operations (>10ms)
- Top accessed files (file paths captured from `open()` events)
- I/O bandwidth metrics (total bytes, average bytes, throughput)

### CPU Statistics
- Thread switch count
- Block time analysis (avg, max, percentiles)

### CPU Usage by Process
- CPU percentage per process
- Top CPU consumers

### Process Activity
- Active processes
- Top processes by event count
- Event distribution per process

### Activity Timeline
- Event distribution over time
- Activity bursts detection

### Connection Patterns
- Connection pattern analysis (steady, bursty, sporadic)
- Average and peak connection rates
- Unique connection targets

### Network I/O Patterns
- Send/receive ratio
- Average and peak throughput

### Process and Syscall Activity
- Process execution tracking (execve events)
- Process creation (fork/clone events; new threads are not reported)
- File descriptor operations (open/openat and close)
- File descriptor leak detection (opens vs closes)
- Top opened files
- Process lifecycle patterns

### Stack Traces for Slow Operations
- User-space stack traces for operations exceeding thresholds
- Symbol resolution for stack frames
- Grouped by operation type and latency
- Helps pinpoint exact code paths causing performance issues

### Potential Issues
- High error rates
- Performance problems
- RTT spikes
- File descriptor leaks
- Lock contention hotspots

## Examples

### Debug Slow API Responses

```bash
# Trace for 1 minute to see connection patterns
./bin/podtrace -n production api-server --diagnose 1m
```

Look for:
- High connection latency in Connection Statistics
- RTT spikes in TCP Statistics
- DNS lookup delays

### Investigate File I/O Issues

```bash
# Monitor file system operations
./bin/podtrace -n production database-pod --diagnose 30s
```

Check:
- File System Statistics for slow operations
- Top accessed files (file paths captured from `open()` events)
- Read/write latency percentiles
- I/O bandwidth and throughput metrics

### Monitor CPU Scheduling

```bash
# Watch CPU scheduling in real-time
./bin/podtrace -n production worker-pod
```

Monitor:
- CPU Statistics for thread blocking
- CPU Usage by Process
- Activity bursts

### Track DNS Performance

```bash
# Analyze DNS lookups
./bin/podtrace -n production web-app --diagnose 20s
```

Review:
- DNS Statistics section
- DNS latency percentiles
- Top DNS targets
- DNS error rates

## Tips

1. **Start with diagnose mode** for initial analysis
2. **Use real-time mode** for ongoing monitoring
3. **Adjust duration** based on your needs (longer = more data)
4. **Check Potential Issues** section for automatic problem detection
5. **Compare percentiles** (P50 vs P95 vs P99) to identify outliers

## Limitations

- By default traces every running container of each selected pod, including
  sidecars — event volume grows accordingly for sidecar-heavy pods (e.g.
  service meshes); narrow to one container with `--container`
- Requires kernel **5.15+** with BTF support (see [compatibility.md](compatibility.md#hard-requirement-515)). Full L7
  protocol tracing (HTTP/1.1, HTTP/2, HTTP/3, gRPC) additionally needs the
  `bpf_loop` helper — mainline **5.17+**, or a distribution that backports it
  (e.g. RHEL 9's 5.14). podtrace probes for `bpf_loop` at load time (a real
  capability check, not a version guess), and on kernels without it it
  automatically disables just the L7 probes and continues with core L4 tracing
  (network, DNS, filesystem, CPU, syscalls) rather than failing.
- File path tracking uses inode-based correlation (once the backend has loaded)
- DNS tracking may be unavailable if libc path cannot be determined
- CPU scheduling tracking requires tracepoint permissions
- Stack trace symbol resolution requires `addr2line` tool and debug symbols
- Database query tracing requires matching database client libraries (libpq, libmysqlclient)
- Some syscall probes may be unavailable on certain kernel versions; closes are traced through `file_close_fd` on Linux 6.7+ and `close_fd` before it

## Troubleshooting

**No events collected:**
- Verify the pod is running and active
- Check that the application is making system calls
- Ensure cgroup path was found correctly
- **When running as a DaemonSet/container:** Podtrace must see the **host’s** cgroup and process filesystems and (for CRI) the container runtime socket. Otherwise resolution or event filtering uses the container’s own `/sys/fs/cgroup` and `/proc`, so either resolution fails or every event is filtered out. See [Running as a DaemonSet](#running-as-a-daemonset) in the installation doc and set `PODTRACE_CGROUP_BASE`, `PODTRACE_PROC_BASE`, and (if using CRI) `PODTRACE_CRI_ENDPOINT` to the host mount points.

**High CPU usage:**
- This is normal for high-event-rate applications
- Consider filtering or reducing trace duration

**Permission errors:**
- Run with `sudo` or set capabilities
- Check kernel version and BTF support
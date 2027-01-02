# Development Guide

## Project Structure

```
podtrace/
├── bpf/                    # eBPF source code
│   ├── common.h            # Common definitions and includes
│   ├── maps.h              # BPF map definitions
│   ├── events.h            # Event types and structures
│   ├── helpers.h           # Helper functions
│   ├── network.c           # Network probes (TCP, UDP, DNS, HTTP, retransmissions, errors)
│   ├── filesystem.c        # Filesystem probes
│   ├── cpu.c               # CPU/scheduling probes and lock contention
│   ├── memory.c            # Memory probes
│   ├── syscalls.c          # System call probes (exec, fork, open, close)
│   ├── podtrace.bpf.c      # Main eBPF program (includes all modules)
│   └── vmlinux.h           # Kernel types
├── cmd/
│   └── podtrace/
│       └── main.go         # Application entry point
├── internal/
│   ├── diagnose/           # Diagnostic analysis
│   │   ├── analyzer/       # Analysis functions (DNS, network, FS, CPU)
│   │   ├── detector/       # Issue detection
│   │   ├── profiling/      # CPU profiling and timeline analysis
│   │   ├── tracker/        # Connection and process tracking
│   │   └── diagnose.go     # Main Diagnostician struct
│   ├── ebpf/               # eBPF integration
│   │   ├── filter/         # Cgroup filtering
│   │   ├── parser/         # Event parsing
│   │   ├── probes/         # Probe attachment
│   │   └── tracer.go       # Main Tracer struct
│   ├── events/             # Event types and formatting
│   ├── kubernetes/         # K8s pod resolution
│   ├── metricsexporter/    # Prometheus metrics
│   └── validation/         # Input validation
├── scripts/                # Build and setup scripts
├── test/                   # Test utilities and integration tests
│   ├── integration_test.go # Integration test framework
│   └── *.sh                # Test setup and utility scripts
└── docs/                    # Documentation
```

## Building

### Prerequisites

- Go 1.27+ (or any earlier 1.x with `GOTOOLCHAIN=auto`, which downloads
  the toolchain version declared in `go.mod` automatically)
- Clang and LLVM 18+, libbpf headers 0.8+
- Linux kernel 5.15+ with BTF to run the agent or the kernel tests (see
  [compatibility.md](compatibility.md#hard-requirement-515))

### Build Commands

```bash
# Install dependencies
make deps

# Build eBPF and Go binary
make build

# Build and set capabilities
make build-setup

# Clean build artifacts
make clean
```

### Test Commands

```bash
# Run all tests
make test

# Run unit tests only
make test-unit

# Run integration tests
make test-integration

# Run the tests that need a compiled BPF object and root (asks for sudo)
make test-bpf-kernel

# Run benchmarks
make test-bench

# Run all tests (unit + integration + benchmarks)
make test-all

# Generate coverage report
make coverage
```

### Development Workflow

1. **Modify eBPF code** (`bpf/podtrace.bpf.c`)
2. **Rebuild**: `make build`
3. **Test**: Run against a test pod
4. **Iterate**: Repeat as needed

### Iterating on a kind cluster

A rebuilt image does **not** reach a running pod on its own. `make docker-build`
tags `ghcr.io/gma1k/podtrace:dev`, so after `kind load` the DaemonSet and
Deployment manifests are byte-identical to what is already applied, Helm and
the API server both see no change and leave the pods alone. `helm upgrade` and
`kubectl rollout restart` are equally ineffective, and the operator reconciles
away any manual `kubectl set env` on the DaemonSet.

The only reliable step is deleting the pods:

```bash
make docker-build
kind load docker-image ghcr.io/gma1k/podtrace:dev --name kind

# Delete, do not restart. Both the agents and the operator.
kubectl -n podtrace-system delete pod -l podtrace.io/component=agent
kubectl -n podtrace-system delete pod -l app.kubernetes.io/component=operator
```

Then confirm the pods are actually new, because a rollout that quietly did
nothing looks exactly like one that succeeded:

```bash
kubectl -n podtrace-system get pods -o custom-columns=\
NAME:.metadata.name,START:.status.startTime --no-headers
```

Forgetting the **operator** is the subtle case: agent-visible behaviour comes
from environment the operator renders onto the DaemonSet, so a stale operator
makes a new CRD field look like a broken translation while the code is fine.

This affects the `dev` tag only. A released install pins `image.digest` or a
real version tag, so a new image is a new pod spec and rolls normally.

### Adding a field to a CRD

Two things must both happen, and skipping the first fails quietly:

```bash
make manifests generate                    # regenerate the CRD YAML
helm upgrade podtrace deploy/charts/podtrace --namespace podtrace-system
```

The CRDs live in `templates/crds/`, so `helm upgrade` does install them — but
until it runs, the cluster's schema does not know the field. A `kubectl patch`
setting it gets only a warning:

```
Warning: unknown field "spec.agent.metrics.inspections.holdTime"
```

The field is silently dropped, the agent keeps its default, and the symptom is
indistinguishable from an operator that failed to translate it. If a new
knob appears to have no effect, check the cluster's CRD before the code:

```bash
kubectl get crd tracerconfigs.podtrace.io -o yaml | grep -c holdTime
```

## Code Organization

### eBPF Layer (`bpf/`)

- **podtrace.bpf.c**: Main eBPF program (includes all modules)
- **common.h**: Common definitions, constants, includes
- **maps.h**: All BPF map definitions
- **events.h**: Event type definitions and structures
- **helpers.h**: Helper functions (get_key, calc_latency, format_ip, get_event_buf, capture_user_stack, etc.)
- **network.c**: Network probes (TCP, UDP, DNS, HTTP, connections, retransmissions, errors)
- **filesystem.c**: Filesystem probes (read, write, fsync)
- **cpu.c**: CPU/scheduling probes (sched_switch) and lock contention (futex, pthread)
- **oncpu.c** / **oncpu.h**: the 99 Hz on-CPU sampler (perf_event) and the hooks that tie its samples to HTTP requests
- **memory.c**: Memory probes (page_fault, oom_kill)
- **syscalls.c**: System call probes (execve, fork, open, close)

### Application Layer (`cmd/` and `internal/`)

- **main.go**: CLI entry point
  - Parses command-line arguments
  - Coordinates components
  - Handles real-time and diagnose modes

- **ebpf/**: eBPF integration
  - `loader.go`: Loads eBPF object file
  - `tracer.go`: Main Tracer struct managing eBPF programs and event collection
  - `filter/`: Cgroup filtering logic
  - `parser/`: Event parsing from ring buffer
  - `probes/`: Probe attachment logic

- **events/**: Event handling
  - Event type definitions
  - Event formatting for display

- **kubernetes/**: K8s integration
  - Pod resolution
  - Container ID extraction
  - Cgroup path finding

- **diagnose/**: Diagnostic analysis
  - `diagnose.go`: Main Diagnostician struct and orchestration
  - `analyzer/`: Analysis functions (DNS, network, filesystem, CPU)
  - `detector/`: Issue detection logic
  - `profiling/`: CPU profiling and timeline analysis
  - `tracker/`: Connection and process tracking

- **metricsexporter/**: Metrics
  - Prometheus metric definitions
  - HTTP server for metrics endpoint

- **validation/**: Input validation
  - Pod name, namespace validation
  - PID, container ID validation
  - Process name sanitization

## Adding New Event Types

### 1. Define Event Type

In `internal/events/events.go`:

```go
const (
    // ... existing types
    EventNewType EventType = iota
)
```

### 2. Add eBPF Probe

In `bpf/podtrace.bpf.c` or appropriate module file:

```c
SEC("kprobe/new_function")
int kprobe_new_function(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u32 tid = (u32)bpf_get_current_pid_tgid();
    u64 key = get_key(pid, tid);
    u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&start_times, &key, &ts, BPF_ANY);
    return 0;
}

SEC("kretprobe/new_function")
int kretprobe_new_function(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u32 tid = (u32)bpf_get_current_pid_tgid();
    u64 key = get_key(pid, tid);
    u64 *start_ts = bpf_map_lookup_elem(&start_times, &key);
    if (!start_ts) {
        return 0;
    }
    
    struct event *e = get_event_buf();
    if (!e) {
        bpf_map_delete_elem(&start_times, &key);
        return 0;
    }
    
    e->timestamp = bpf_ktime_get_ns();
    e->pid = pid;
    e->type = EVENT_NEW_TYPE;
    e->latency_ns = calc_latency(*start_ts);
    e->error = PT_REGS_RC(ctx);
    
    capture_user_stack(ctx, pid, tid, e);
    bpf_ringbuf_output(&events, e, sizeof(*e), 0);
    bpf_map_delete_elem(&start_times, &key);
    return 0;
}
```

**Important**: Always use `get_event_buf()` instead of stack-allocating `struct event` to avoid BPF stack overflow (512 byte limit). The same applies to stack traces - use `stack_buf` via `capture_user_stack()`.

If a task can wait inside the function, as in a read, a send or a lock, a kretprobe alone will drop returns once more tasks wait there than its instance pool holds. Build the return twice from one body, as `tcp_recvmsg_return()` in `bpf/network.c` does: the kretprobe passes `PT_REGS_RC(ctx)`, a `SEC("fexit/new_function")` program passes what `bpf_get_func_ret()` reads, and the pair goes into `returnTracing` in `internal/ebpf/probes/return_tracing.go`, which attaches the fexit where the kernel can load it. On 5.15 and 5.16 the loader turns the `bpf_get_func_ret()` call into a direct read of the return value, so call it first in the program, before any branch.

**Loops**: walk a buffer with a bounded `for` loop whose heavy step is its own `__noinline` function, as `http_scan_step()` in `bpf/http.c` does, not with `bpf_loop()`, which 5.15 does not have. Without the separate function the 5.15 verifier runs out of room.

### 3. Register Probe

In `internal/ebpf/probes/probes.go`, add to `AttachProbes()`:

```go
probes := map[string]string{
    "kprobe_new_function": "new_function",
    "kretprobe_new_function": "new_function",
}
```

### 4. Handle Events

In `internal/events/events.go`, add formatting:

```go
func (e *Event) FormatMessage() string {
    switch e.Type {
    case EventNewType:
        return fmt.Sprintf("[NEW] ...")
    }
}
```

### 5. Add Metrics (Optional)

In `internal/metricsexporter/promexporter.go`:

```go
var newMetric = prometheus.NewHistogramVec(...)

prometheus.MustRegister(newMetric)

case events.EventNewType:
    ExportNewMetric(e)
```

## Testing

Podtrace has a comprehensive test suite ensuring reliability, security, and performance. The test infrastructure includes unit tests, integration tests, benchmarks, and CI/CD integration.

### Test Structure

```
internal/
├── ebpf/
│   ├── parser/
│   │   ├── parser.go
│   │   └── parser_test.go          # Unit tests for event parsing
│   └── filter/
│       ├── filter.go
│       └── filter_test.go          # Unit tests for cgroup filtering
├── validation/
│   ├── validation.go
│   └── validation_test.go          # Unit tests for input validation (100% coverage)
├── events/
│   ├── events.go
│   └── events_test.go              # Unit tests for event formatting
└── diagnose/
    ├── analyzer/
    │   ├── *.go
    │   └── analyzer_test.go        # Unit tests for analysis (100% coverage)
    ├── detector/
    │   ├── issues.go
    │   └── issues_test.go          # Unit tests for issue detection (100% coverage)
    └── diagnose_test.go            # Unit tests for report generation
test/
└── integration_test.go              # Integration tests
```

### Running Tests

#### Run All Tests
```bash
# Run all unit tests
make test

# Run with race detection
go test -race ./internal/...

# Run with coverage
go test -coverprofile=coverage.out ./internal/...
go tool cover -html=coverage.out
```

#### Run Specific Test Packages
```bash
# Test parser
go test ./internal/ebpf/parser/...

# Test filter
go test ./internal/ebpf/filter/...

# Test validation
go test ./internal/validation/...

# Test analyzer
go test ./internal/diagnose/analyzer/...

# Test detector
go test ./internal/diagnose/detector/...
```

#### Run Benchmarks
```bash
# Run all benchmarks
make test-bench

# Run specific benchmark
go test -bench=. -benchmem ./internal/ebpf/parser/...
```

#### Run Integration Tests
```bash
# Integration tests (require Kubernetes cluster)
go test ./test/... -v
```

#### Load the collection on older kernels

The kernel on your machine and on the CI runners is recent, and recent
verifiers accept programs older ones reject: a combined stack over 512
bytes (fine from 6.13), a bound learned from a register-to-register
compare (6.8), task helpers in cgroup_skb or sock_ops programs. One
rejected program fails the whole collection, so the agent comes up with
no tracing at all.

The `verifier` jobs in
[ebpf-build.yml](../.github/workflows/ebpf-build.yml) catch that. On every
BPF change they boot 5.15, 6.1, 6.6 and 6.12 kernels from
`ghcr.io/cilium/ci-kernels` with [vimto](https://github.com/lmb/vimto) and
load the collection exactly as the agent does (`loadCollection`). To run
one locally (needs QEMU and access to `/dev/kvm`, no root):

```bash
make internal/ebpf/embedded/podtrace.amd64.bpf.o BPF_GOARCH=amd64
CGO_ENABLED=0 go test -c -tags bpf_loadtest -o bin/tracer-load.test ./internal/ebpf/tracer/
CGO_ENABLED=0 go install lmb.io/vimto@v0.4.0   # vimto itself must be static
PODTRACE_BPF_OBJECT=$PWD/internal/ebpf/embedded/podtrace.amd64.bpf.o \
  vimto -kernel ghcr.io/cilium/ci-kernels:6.1 -sudo -memory 2G exec -- \
  "$PWD/bin/tracer-load.test" -test.v -test.run TestTracerCollectionLoadsOnRunningKernel
```

The test stops at the first program a kernel rejects and names it, so a
fix may need several rounds. When a program needs a capability only newer
kernels allow, give it a `<name>__compat` variant without it: the agent
loads that only when the kernel rejects the preferred program (see
`withCompatFallback`).

### Manual Testing

1. **Create test pod**:
   ```bash
   kubectl run test-pod --image=nginx:1.31@sha256:d7651a0bea498cc758e97b83fd83bfd43971169f4a5ef8009ccda1cec48813e7 -n default
   ```

2. **Run podtrace**:
   ```bash
   ./bin/podtrace -n default test-pod --diagnose 10s
   ```

3. **Verify output**: Check diagnostic report

### Test Best Practices

1. **Test edge cases**: Empty inputs, nil values, boundary conditions
2. **Test error paths**: Ensure errors are handled correctly
3. **Use table-driven tests**: For multiple test cases
4. **Benchmark critical paths**: Identify performance regressions
5. **Run with race detection**: Catch concurrency bugs
6. **Maintain high coverage**: Especially for security-critical code
7. **Document test purpose**: Explain what each test validates

## Debugging

### eBPF Program Debugging

1. **Check compilation**:
   ```bash
   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -mcpu=v3 \
         -Ibpf -I. -c bpf/podtrace.bpf.c -o internal/ebpf/embedded/podtrace.amd64.bpf.o
   ```

2. **Check kernel logs**:
   ```bash
   sudo dmesg | tail -20
   ```

3. **Verify probe attachment**:
   ```bash
   sudo bpftool prog list
   ```

### Application Debugging

1. **Enable verbose logging**: Add debug prints
2. **Check event flow**: Verify events are being read
3. **Test cgroup filtering**: Ensure events are filtered correctly

### Common Issues

**Probe not attaching:**
- Check function name exists in kernel
- Verify kernel version compatibility
- Check permissions

**No events:**
- Verify pod is active
- Check cgroup path resolution
- Ensure application makes system calls

**High overhead:**
- Reduce event rate
- Optimize eBPF code
- Check ring buffer size

## Code Style

Formatting and lint rules are documented once in
[CONTRIBUTING.md](../CONTRIBUTING.md#code-style), including the pinned
golangci-lint version, the enabled linter set, and the shell checks. This
section is a quick reference only.

| Task | Command |
|---|---|
| Lint Go (same version CI pins) | `make lint` |
| Format Go | `make fmt` |
| List files that are not gofmt-clean | `make fmt-check` |
| Lint the Helm chart | `make helm-lint` |

`make lint` downloads the pinned golangci-lint release binary into `bin/` on
first use. Do not install it with `go install`, which builds it against an older
Go toolchain and produces a binary that refuses to run on this module.

- **C**: Follow kernel coding style for eBPF
- **Comments**: Document public functions and complex logic
- **Error handling**: Always handle errors explicitly

## Contributing

1. **Fork** the repository
2. **Create** a feature branch
3. **Make** your changes
4. **Test** thoroughly
5. **Submit** a pull request

## Dependencies

### Go Modules

Dependencies are managed via `go.mod`:
- `github.com/cilium/ebpf`: eBPF library
- `github.com/spf13/cobra`: CLI framework
- `k8s.io/client-go`: Kubernetes client
- `github.com/prometheus/client_golang`: Prometheus client

### System Dependencies

- Clang/LLVM 18+: For eBPF compilation
- Kernel headers: For BTF support

## Performance Considerations

- **Ring buffer size**: Adjust if seeing drops
- **Map sizes**: Balance memory vs. capacity
- **Event filtering**: Filter early in user space
- **Process name caching**: Reduces /proc reads

## Security

- **Input validation**: Always validate user input (see `internal/validation/`)
- **Process name sanitization**: Prevent injection attacks
- **Format string protection**: All user data is sanitized before use in `fmt.Sprintf`
- **Path traversal prevention**: Container ID validation prevents `..` and `/` attacks
- **Command execution security**: Uses `exec.CommandContext` with separate arguments (no shell injection)
- **Capability requirements**: Document required capabilities
- **Rate limiting**: Protect metrics endpoint

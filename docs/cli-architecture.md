# CLI architecture: the node-spawn model

`kubectl podtrace` (and the standalone `podtrace` binary) doesn't load
eBPF on the workstation it's invoked from. It identifies the node
hosting each target pod and runs a short-lived privileged pod *on
that node*; eBPF is loaded inside the spawned pod against the host
namespaces it mounts.

## Why

eBPF code runs in the kernel of the machine where it's loaded. The
workstation's kernel has no visibility into a remote node's processes
or cgroups, so loading eBPF on the workstation can only observe the
workstation itself. The CLI used to assume the workstation was the
kubelet host; that worked on kind, minikube, and docker-desktop but
silently failed on any real cluster (Talos, GKE, EKS, AKS, OpenShift,
Fargate, anywhere the workstation isn't the node).

The spawn model fixes the structural mismatch: the kernel that loads
eBPF is the same kernel running the target pod.

## What the spawn looks like

```
                  workstation                          target node (kubelet host)
 ┌──────────────────────────────────┐      ┌─────────────────────────────────────────┐
 │ kubectl podtrace -n app api-pod  │      │                                         │
 │  │                               │      │  /sys/fs/cgroup ─┐                      │
 │  │ ResolveTargetNodes()          │ ──▶  │  /proc           ├─ mounted at /host/*  │
 │  │ → app/api-pod on worker-3     │      │  /run/containerd ┘  in spawned pod      │
 │  │                               │      │                                         │
 │  │ Create privileged Pod         │ ──▶  │  podtrace-cli-worker-3-abc12345         │
 │  │ on worker-3, hostPID, mounts  │      │   ├─ podtrace --pods app/api-pod ...    │
 │  │                               │      │   ├─ PODTRACE_NODE_LOCAL=1              │
 │  │ Attach to pod stdout/stderr   │ ◀──  │   ├─ PODTRACE_PROC_BASE=/host/proc      │
 │  │                               │      │   ├─ PODTRACE_CGROUP_BASE=...           │
 │  │ Print events to terminal      │      │   └─ loads eBPF, attaches to cgroup     │
 │  │                               │      │                                         │
 │  │ on exit: Delete spawn pod     │ ──▶  │  (gone)                                 │
 └──────────────────────────────────┘      └─────────────────────────────────────────┘
```

The spawned pod runs the **same** `podtrace` binary the user has on
their workstation, just inside the node's kernel. The
`PODTRACE_NODE_LOCAL=1` env var tells the child binary it's already
on the kubelet host and to skip the spawn step itself (no recursion).

## When the spawn is skipped

Three conditions short-circuit the spawn and run eBPF on the local
host instead:

1. `--local` flag set explicitly.
2. `PODTRACE_NODE_LOCAL=1` env var set (the child uses this).
3. The cluster is reached through the in-cluster ServiceAccount — the
   binary runs inside a Pod with no kubeconfig of its own, typical when the
   operator launches a session Job.

Like kubectl, the CLI prefers a kubeconfig: `--kubeconfig`, then the
`KUBECONFIG` path list, then `~/.kube/config`, and only when none of them
names a cluster, the in-cluster ServiceAccount. A CLI run from a CI or
debug pod with `KUBECONFIG` pointing at another cluster therefore traces
that cluster, spawning there as it would from a workstation. `--context`
picks a context from the same kubeconfig.

## Stopping a trace

The first Ctrl+C (or SIGTERM) stops a spawned trace the way it stops a
`--local` one: each spawn pod is deleted with a 30s grace period, so its
podtrace gets SIGTERM, prints its final report and Kubernetes Events
section, and the CLI keeps streaming until it exits, then exits 0. A
Ctrl+C before the spawn pod is streaming exits 130 with nothing to
report. A second Ctrl+C stops at once.

### Use `--local` for kind / minikube / docker-desktop

These setups run cluster nodes as docker containers on your workstation,
which means the workstation kernel **is** the cluster's kernel. The
spawn step exists to bridge a different-kernel gap that doesn't apply
here, so it's pure overhead — pod-create latency, an image pull,
PodSecurity labelling, RBAC bootstrap, all of it skippable.

```bash
# kind / minikube / docker-desktop — fastest, zero setup
./bin/podtrace --local -n my-app my-pod
```

`--local` needs the agent's capability set on the local binary: `CAP_BPF`,
`CAP_PERFMON`, `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_SYS_RESOURCE` and
`CAP_SYS_PTRACE` (for uprobes in containers that do not run as root).
A tarball cannot carry file capabilities, so set them once with
`sudo ./scripts/setup-capabilities.sh /path/to/podtrace`; for source
builds, `make build-setup` and `./scripts/build-and-setup.sh` run it as
their last step. The script leaves the binary executable by its owner
only, or by `PODTRACE_GROUP` when set. **`cp` does NOT preserve file capabilities** — if
you copy the binary somewhere else (like `~/.krew/bin/`), re-run
`sudo ./scripts/setup-capabilities.sh /path/to/copy` or just invoke the
original `./bin/podtrace` directly.

For all other clusters (Talos, EKS, GKE, AKS, OpenShift, bare-metal,
Fargate), do **not** use `--local` — the workstation kernel isn't the
node's, and eBPF on the workstation can't see the target pod's
syscalls. The default spawn behavior is the correct choice.

## RBAC

### What the workstation needs (your kubeconfig)

The user running `kubectl podtrace` needs to be able to:

```yaml
rules:
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["create", "get", "delete", "list", "watch"]
- apiGroups: [""]
  resources: ["pods/log", "pods/attach"]
  verbs: ["get", "create"]
```

Cluster-wide read on `pods` is required for target selection. `pods/attach` is
preferred (real Ctrl+C and stdin); the CLI falls back to `pods/log` (read-only)
when attach is denied and prints a degraded-mode warning. Any user with `view` +
`pod-exec` already has this — there is nothing to apply.

An attach stream only carries output written after it connects. So the
spawned podtrace waits until the CLI is attached before it writes anything,
and its first lines (resolved targets, skipped targets, warnings) are not
lost. The CLI sends one byte over the attached stdin as the go-ahead, then
forwards your terminal as before. It checks `pods/attach` with a
SelfSubjectAccessReview first. When attach is denied there is nothing to
wait for: the `pods/log` fallback replays the pod's output from its start.
If the go-ahead never arrives, the child warns and continues after 30s.

### What the spawn pod needs (zero, by default)

**The spawn pod needs no permissions and carries no cluster credentials.**
The workstation pre-resolves each target pod's containerID and hands it to
the spawn pod via a hidden `--preresolved-pod` flag; the child binary builds
its `PodInfo` from that hand-off without a Kubernetes API call. This is what
makes `kubectl podtrace -n ns pod` work out-of-the-box on a fresh cluster.
Unless `--service-account` (or `PODTRACE_SPAWN_SA`) names one, the pod sets
`automountServiceAccountToken: false`, so a node-privileged pod never holds
the spawn namespace's default token.

Exporter endpoints given with `--tracing-otlp-endpoint`,
`--tracing-jaeger-endpoint` and `--tracing-splunk-endpoint` reach the spawn
pod through its per-run Secret, never its args, so an API key in a query
string or a token in a path is not visible to `kubectl get pod -o yaml` or
the audit log.

The optional [deploy/cli-rbac/role.yaml](../deploy/cli-rbac/role.yaml) ServiceAccount + ClusterRole gives
the spawn pod an identity, with `--service-account=podtrace-cli`, that may
read pods for peer enrichment. `--report-to` uploads from inside the pod, so
it needs `--service-account` naming a ServiceAccount that may write the
ConfigMap or Secret. Without one the CLI refuses the flag before it traces;
`--local` uploads with your kubeconfig instead.
Kubernetes `Event` correlation runs on the workstation with your kubeconfig.

## Settings the spawned pod receives

The spawned pod runs with the CLI's tracing configuration. Flags are passed
as arguments. Exporter endpoints and keys, from a flag or from the
environment (`PODTRACE_OTLP_ENDPOINT`, `PODTRACE_JAEGER_ENDPOINT`,
`PODTRACE_SPLUNK_ENDPOINT`, `PODTRACE_SPLUNK_TOKEN`,
`PODTRACE_DATADOG_ENDPOINT`, `PODTRACE_DATADOG_API_KEY`,
`PODTRACE_ZIPKIN_ENDPOINT`), reach it through its credential Secret, so
they never appear in the pod spec; a flag wins over the environment. The
tracing switches `PODTRACE_TRACING_ENABLED`, `PODTRACE_TRACING_SAMPLE_RATE`,
`PODTRACE_TRACING_SYNTHESIZE_SPANS`, `PODTRACE_TRACING_EXPORT_UNSAMPLED_SPANS`,
`PODTRACE_TRACING_EXPORTER_TIMEOUT` and `PODTRACE_CAPTURE_HEADERS` are set
on it as plain environment.

`PODTRACE_BTF_FILE` works like `--btf-file`, which wins over it: it names a
file on the **node**, which is mounted into the pod. `PODTRACE_CRI_ENDPOINT`
names a socket on the node and is mounted the same way.

## PodSecurity

The spawn pod is privileged: `hostPID=true`, capabilities `BPF`,
`SYS_ADMIN`, `PERFMON`, `SYS_RESOURCE`, `NET_ADMIN`, plus hostPath
mounts for `/sys/fs/bpf`, `/sys/kernel/btf`, `/proc`, `/sys/fs/cgroup`
and the directory of the node's container runtime socket.

The CLI picks that directory from the Node object: `/run/crio` for CRI-O,
`/run/k3s/containerd` for k3s and RKE2, `/var/snap/microk8s/common/run` for
MicroK8s, and `/run/containerd` otherwise, including when you may not read
nodes. With the socket, a trace of one named container keeps following it
across restarts. For any other runtime, such as cri-dockerd, set
`PODTRACE_CRI_ENDPOINT` to its socket on the node.

By default the spawn pod and its credential Secret go to the dedicated
`podtrace-cli` namespace, never the traced pod's namespace: a tenant with
`pods/exec` or `secrets get` in their own namespace must not be able to
reach a node-privileged pod or the exporter credentials. The CLI creates
`podtrace-cli` with `pod-security.kubernetes.io/enforce=privileged` on
first use. If you may not create namespaces, it prints the commands an
admin runs once:

```bash
kubectl create namespace podtrace-cli
kubectl label ns/podtrace-cli pod-security.kubernetes.io/enforce=privileged \
  app.kubernetes.io/managed-by=podtrace-cli
```

The CLI uses an existing `podtrace-cli` namespace only when it carries
`app.kubernetes.io/managed-by=podtrace-cli`. Whoever creates a namespace
controls it, so on a cluster with self-service namespaces (Capsule, HNC,
Rancher projects) a tenant could claim the name first and receive the
node-privileged spawn pod and its credentials. A namespace a tenancy
controller marks as a tenant's is refused even with the label, and so is
one where a RoleBinding grants anything to a user, a group or another
namespace's ServiceAccount, as project-request flows do for the requester.
Bindings to the namespace's own ServiceAccounts are accepted. If you may
not read the namespace or list its RoleBindings, or want to use one that
fails these checks, name it
explicitly with `--spawn-namespace=podtrace-cli` (or
`PODTRACE_SPAWN_NAMESPACE`), which skips the checks.

`--spawn-namespace=<ns>` picks another namespace. Pointing it at the
target namespace still works, but the CLI warns, because whoever can exec
into pods there can then reach the spawn pod. A namespace that enforces
`restricted` or `baseline` rejects the spawn pod, and the CLI prints the
exact `kubectl label` remediation.

## Reaping leaked pods

If the CLI crashes or its connection drops before the in-process
`defer Delete` runs, the spawn pod survives until its
`activeDeadlineSeconds` ceiling (default 1h) kicks in. To clean up
sooner, the next CLI invocation runs a reaper that lists pods
labelled `app.kubernetes.io/managed-by=podtrace-cli`,
`podtrace.io/owner-host=<hostname>`. It deletes a pod older than 2h, and
a younger one only when its `podtrace.io/owner-machine` label names this
workstation and the CLI process that spawned it has exited. The machine
label is a random ID the CLI keeps in `podtrace/machine-id` under your
user config directory, so collaborators whose laptops share a hostname
don't reap each other's live pods.

Manual reaper:

```bash
kubectl delete pods -A -l app.kubernetes.io/managed-by=podtrace-cli
```

## Image source

The spawn pod runs the container image baked at link time:
`ghcr.io/gma1k/podtrace:<CLI version>`. Override precedence:

1. `--image <ref>` flag
2. `PODTRACE_IMAGE` env var
3. Linker default (`-X .../config.Image`, set by the Makefile)

Dev builds (CLI version like `dev` or `dev-<sha>`) have no published
image, so they fall back to `ghcr.io/gma1k/podtrace:latest` and emit
a startup warning telling the user to pin a real tag.

## Multi-node fan-out

When `--pods` / `--pod-selector` / `--all-in-namespace` resolves to
pods on multiple nodes, the CLI launches one spawn pod per node and
streams them concurrently. Output lines are prefixed with
`[<node-name>] ` when more than one node is in play, so collated
output is greppable per node.

`v1` snapshot semantics: the target set is resolved once at start.
If new pods matching the selector appear on a fresh node mid-run,
they're not picked up. To trace them, restart the CLI.

# Running podtrace on OpenShift / OKD

## Install via OperatorHub

The simplest install path on OpenShift is via the embedded
[OperatorHub catalog](https://operatorhub.io/operator/podtrace):
**Operators → OperatorHub → search "podtrace" → Install**. The
operator is installed via Operator Lifecycle Manager (OLM), which
handles RBAC, SCC association, install plan execution, and future
upgrades.

CLI equivalent (works on any OLM cluster):

```bash
oc apply -f - <<EOF
apiVersion: v1
kind: Namespace
metadata:
  name: podtrace-system
  labels:
    pod-security.kubernetes.io/enforce: privileged
---
apiVersion: operators.coreos.com/v1
kind: OperatorGroup
metadata:
  name: podtrace
  namespace: podtrace-system
---
apiVersion: operators.coreos.com/v1alpha1
kind: Subscription
metadata:
  name: podtrace
  namespace: podtrace-system
spec:
  channel: stable
  name: podtrace
  source: community-operators
  sourceNamespace: openshift-marketplace
EOF
```

> On non-OpenShift OLM clusters, change `source` to
> `operatorhubio-catalog` and `sourceNamespace` to `olm`.

The agents and session Jobs run in the namespace the Subscription is in, so
give podtrace a namespace of its own that admits privileged pods. In another
namespace, pass it to `kubectl podtrace status --system-namespace <namespace>`.

The rest of this document covers the **manual install path** (Helm
chart or raw manifests) and OpenShift-specific operational notes
(SCC, SELinux, CRI-O cgroup mode), relevant whether you installed
via OperatorHub or manually.

## Overview

OpenShift uses CRI-O as the container runtime and enforces strict security
through Security Context Constraints (SCC). SELinux is enabled in Enforcing
mode by default on all RHEL-based OpenShift nodes.

| Requirement | OpenShift 4.x |
|-------------|:-------------|
| Container runtime | CRI-O |
| cgroup driver | systemd |
| cgroup version | v1 (≤4.13) / v2 (≥4.14) |
| SELinux | Enforcing |
| Kernel | RHEL 9 (5.14) ⚠️ unverified: it loads only if the kernel backports the 5.15 BPF attach cookie ([hard requirement](compatibility.md#hard-requirement-515)); RHEL 8 (4.18) ❌. Mainline `bpf_loop` = 5.17+; older kernels auto-run core L4 only |
| BTF | ✅ (RHEL 9 kernel), partial (RHEL 8) |

## Install with Helm

```bash
oc create namespace podtrace-system
oc label namespace podtrace-system pod-security.kubernetes.io/enforce=privileged
```

Create the [Security Context Constraints](#security-context-constraints) below,
then install the chart:

```bash
helm install podtrace oci://ghcr.io/gma1k/charts/podtrace \
  --namespace podtrace-system \
  --set operator.enabled=true
```

The chart and the operator create the ServiceAccounts and RBAC, including read
access to pods. The CLI uses your own account: OpenShift answers
`pods "..." not found` for a pod in a namespace you cannot read, rather than
`forbidden`, to avoid leaking that it exists.

## CRI socket

The agent and session Jobs find a container's cgroup by scanning the node's
cgroup filesystem, so they need no runtime socket. The pod that
`kubectl podtrace` starts also mounts the directory of the CRI-O socket, and
tries in order:

- `/run/crio/crio.sock`
- `/var/run/crio/crio.sock`

Override with: `PODTRACE_CRI_ENDPOINT=unix:///run/crio/crio.sock`

## SELinux

podtrace detects SELinux enforcing mode at startup and logs a warning. The
default container type may not use BPF. The Security Context Constraints below
run podtrace's pods as `spc_t`, which SELinux does not confine.

To keep them confined, set `seLinuxContext` to `type: RunAsAny` instead and
load a policy module built from the denials:

```bash
# Run podtrace once to generate AVC denials, then on the node:
ausearch -m avc -c podtrace --raw | audit2allow -M podtrace-bpf
semodule -i podtrace-bpf.pp
```

## Security Context Constraints

These grant exactly what the agent and session pods ask for, rather than the
`privileged` SCC. They follow the pod specs the operator renders and have not
been tried on an OpenShift cluster yet:

```yaml
apiVersion: security.openshift.io/v1
kind: SecurityContextConstraints
metadata:
  name: podtrace
allowPrivilegedContainer: false
allowPrivilegeEscalation: false
allowHostPID: true
allowHostIPC: false
allowHostNetwork: false
allowHostPorts: false
allowHostDirVolumePlugin: true
readOnlyRootFilesystem: false
allowedCapabilities:
- BPF
- SYS_ADMIN
- PERFMON
- SYS_RESOURCE
- NET_ADMIN
- SYS_PTRACE
runAsUser:
  type: RunAsAny
seLinuxContext:
  type: MustRunAs
  seLinuxOptions:
    type: spc_t
fsGroup:
  type: RunAsAny
supplementalGroups:
  type: RunAsAny
seccompProfiles:
- runtime/default
volumes:
- hostPath
- configMap
- secret
- emptyDir
- projected
```

Every session gets a ServiceAccount of its own, so grant the constraints to
all ServiceAccounts in the namespace and keep other workloads out of it. The
operator itself is unprivileged and runs under `nonroot-v2`:

```bash
oc apply -f podtrace-scc.yaml
oc adm policy add-scc-to-group podtrace system:serviceaccounts:podtrace-system
oc adm policy add-scc-to-user nonroot-v2 -z podtrace-operator -n podtrace-system
```

## Cgroup resolution on OpenShift

On OpenShift ≥ 4.14 with cgroupv2 + systemd driver, CRI-O places container
cgroups under:

```
/sys/fs/cgroup/kubepods.slice/
  kubepods-besteffort.slice/
    kubepods-besteffort-pod<uid>.slice/
      crio-<container-id>.scope/
```

CRI-O's ContainerStatus response may return the path relative to the
`kubepods.slice` scope (omitting the `kubepods.slice/` prefix). podtrace
handles this automatically by trying both the direct path and the
`kubepods.slice/`-prefixed variant.

If cgroup resolution still fails, set `PODTRACE_CRI_CGROUP_FIELDS` to add
custom JSON field names to search in the CRI-O info response:

```bash
PODTRACE_CRI_CGROUP_FIELDS=linux.cgroupsPath,cgroupDirectory
```

## Known issues

- **RHEL 8 kernels** (4.18) are below the floor (BPF ring buffers alone need
  5.8). OpenShift 4.14+ on RHEL 9 uses kernel 5.14, which is below the mainline
  [5.15 requirement](compatibility.md#hard-requirement-515) and loads only where
  RHEL backports the 5.15 BPF attach cookie (unverified). Where it
  loads, it gets full L7 tracing because
  RHEL backports the `bpf_loop` helper (mainline 5.17+); podtrace detects the
  helper at load time, so a kernel without it keeps core L4 tracing and only the
  L7 probes are disabled. On older RHEL 8 nodes, BPF perf buffer fallback is not
  yet implemented.
- **BTF on RHEL 8**: not available by default; install `kernel-devel` and use
  `PODTRACE_BTF_FILE` to point to a matching BTF file.
- **Cross-node tracing**: podtrace traces processes on the node where it runs.
  The agent runs on every node, and the CLI starts its pod on the traced pod's
  node.

## Troubleshooting

| Error | Cause | Fix |
|---|---|---|
| `pods "..." not found` | RBAC: your account cannot GET pods in that namespace | Ask for `view` on that namespace |
| `cgroup path not found for container <id>` | The container is gone, or its runtime reports the path in another field | Check the pod is running, then see [Cgroup resolution](#cgroup-resolution-on-openshift) |
| `CRI endpoint not found` | The node's runtime uses another socket path | Set `PODTRACE_CRI_ENDPOINT` to it |
| `operation not permitted` (BPF) | Missing capabilities or wrong SCC | Apply the `podtrace` SCC above |
| SELinux AVC denial | SELinux blocking BPF syscalls | Use the `spc_t` SCC above, or an audit2allow policy |

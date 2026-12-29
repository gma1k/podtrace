# Running podtrace on Google Kubernetes Engine (GKE)

## Node requirements

| Requirement | Standard node pools | GKE Autopilot |
|-------------|--------------------:|:--------------|
| Kernel BPF kprobes | ✅ Supported | ❌ Not supported |
| BTF available | ✅ (COS, Ubuntu) | N/A |
| cgroup v2 | ✅ Default since GKE 1.26 | N/A |
| Container runtime | containerd | containerd |

**GKE Autopilot does not support BPF kprobes.** Use Standard node pools.

## Install

For most GKE Standard deployments, install the published Helm chart:

```bash
helm install podtrace oci://ghcr.io/gma1k/charts/podtrace \
  --namespace podtrace-system --create-namespace \
  --set operator.enabled=true
```

See [installation.md](installation.md) for the full install guide,
cosign verification, and quickstart manifest.

## Build (from source, for contributors)

Build on any Linux machine, or cross-compile:

```bash
sudo ./scripts/install-deps.sh   # installs clang, libbpf-dev, bpftool, Go
make build
```

## CRI socket

GKE nodes use containerd at the standard path `/run/containerd/containerd.sock`,
which podtrace tries automatically.

## Cgroup layout

GKE uses the systemd cgroup driver with cgroup v2:

```
/sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/
  kubepods-burstable-pod<uid>.slice/cri-containerd-<id>.scope/
```

podtrace's kubelet cgroup-parent auto-detection reads `--cgroup-root` from the
kubelet cmdline and adds it to the search candidates automatically.

## How the agent runs

The chart deploys the agent DaemonSet, so there is no manifest to write by
hand. The operator renders it with `hostPID`, `runAsUser: 0` and the six
capabilities it needs (`BPF`, `SYS_ADMIN`, `PERFMON`, `SYS_RESOURCE`,
`NET_ADMIN`, `SYS_PTRACE`), without `privileged: true`, `hostNetwork` or the
container runtime socket. Its ServiceAccount token gives it the Kubernetes API
access it needs; no cloud identity is involved. Node placement is
`agent.nodeSelector`, `agent.tolerations` and `agent.affinity` in the chart
values.

To run the CLI from a pod of your own, see
[Running in Kubernetes](installation.md#running-in-kubernetes).

## Known issues

- **GKE Sandbox (gVisor)** nodes use a different kernel interface; kprobes are
  not available. Use standard nodes.
- **COS nodes** include BTF in the kernel image; no extra packages needed.
- **Ubuntu nodes** on GKE also ship with BTF; bpftool is available in the node
  OS image.

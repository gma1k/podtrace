# Running podtrace on Azure Kubernetes Service (AKS)

## Node requirements

AKS system nodes run Ubuntu 22.04 with a 5.15+ kernel and BTF enabled by default
since AKS 1.25+. All standard node pools support BPF kprobes.

| Requirement | Ubuntu node pool | Azure Linux (CBL-Mariner) |
|-------------|:----------------|:--------------------------|
| Kernel BPF kprobes | ✅ | ✅ |
| BTF available | ✅ | ✅ |
| cgroup v2 | ✅ Default (Ubuntu 22.04) | ✅ |
| Container runtime | containerd | containerd |
| Cgroup driver | systemd | systemd |

## Install

For most AKS deployments, install the published Helm chart:

```bash
helm install podtrace oci://ghcr.io/gma1k/charts/podtrace \
  --namespace podtrace-system --create-namespace \
  --set operator.enabled=true
```

See [installation.md](installation.md) for the full install guide,
cosign verification, and quickstart manifest.

## Build (from source, for contributors)

```bash
sudo ./scripts/install-deps.sh   # Debian/Ubuntu path
make build
```

## CRI socket

AKS nodes use containerd at `/run/containerd/containerd.sock` (standard path,
tried automatically by podtrace).

## Cgroup layout

AKS uses the systemd cgroup driver. Kubelet on AKS sets `--cgroup-root=/` by
default and slice paths look like:

```
/sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/
  kubepods-burstable-pod<uid>.slice/cri-containerd-<id>.scope/
```

podtrace detects the kubelet `--cgroup-root` flag automatically via
`/proc/<kubelet-pid>/cmdline`.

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

- **Azure Confidential VMs** use SEV-SNP; kernel BPF access is unchanged but
  verify with `dmesg | grep bpf` after deployment.
- **Windows node pools** are not supported (Linux BPF only).

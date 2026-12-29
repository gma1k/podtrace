# Running podtrace on Amazon Elastic Kubernetes Service (EKS)

## Node AMI matrix

| AMI / Node type | Kernel | cgroup | Runtime | BPF kprobes | BTF |
|-----------------|--------|--------|---------|:-----------:|:---:|
| Amazon Linux 2 (AL2) | 5.10 ([5.15 needed](compatibility.md#hard-requirement-515)) | v1 or v2 | containerd | ❌ | ✅ |
| Amazon Linux 2023 (AL2023) | 6.1 | v2 | containerd | ✅ | ✅ |
| Bottlerocket | 5.15+ | v2 | containerd | ✅ | ✅ |
| Ubuntu 20.04 (community) | 5.15 | v2 | containerd | ✅ | ✅ |
| Windows | N/A | N/A | — | ❌ | ❌ |
| AWS Fargate | managed | — | — | ❌ | ❌ |

**Fargate does not support BPF kprobes.** Use EC2 node groups.

## Install

For most EKS deployments, install the published Helm chart:

```bash
helm install podtrace oci://ghcr.io/gma1k/charts/podtrace \
  --namespace podtrace-system --create-namespace \
  --set operator.enabled=true
```

See [installation.md](installation.md) for the full install guide,
cosign verification, and quickstart manifest.

## Build (from source, for contributors)

```bash
sudo ./scripts/install-deps.sh   # auto-detects AL2/AL2023 → dnf
make build
```

## CRI socket paths

EKS nodes use containerd. All standard paths are tried automatically:

- `/run/containerd/containerd.sock` (AL2023, Bottlerocket, Ubuntu)
- `/var/run/containerd/containerd.sock` (AL2 legacy)
- `/run/dockershim.sock` (Bottlerocket host container proxy, older versions)

If a node uses another socket, name it with `PODTRACE_CRI_ENDPOINT`.

## Cgroup layout

### Amazon Linux 2 / AL2023 (systemd driver, cgroup v2)

```
/sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/
  kubepods-burstable-pod<uid>.slice/cri-containerd-<id>.scope/
```

### Bottlerocket (cgroupfs driver, cgroup v2)

```
/sys/fs/cgroup/kubepods/burstable/pod<uid>/<id>/
```

podtrace auto-detects the kubelet `--cgroup-driver` from the process cmdline
and adjusts search candidates accordingly.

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

## Bottlerocket specifics

Bottlerocket's root filesystem is immutable, which does not affect podtrace:
the agent and the pod `kubectl podtrace` starts bring their own binary and
only read the node's `/proc`, cgroup and tracing filesystems. The admin
container is not needed.

## Known issues

- **AL2 with Docker**: AL2 nodes prior to EKS 1.24 used dockershim. These are
  end-of-life; upgrade to containerd-based nodes.
- **IMDSv2**: EC2 metadata calls from pods require `HttpPutResponseHopLimit ≥ 2`
  on the node's instance metadata configuration.

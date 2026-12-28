package nodespawn

import (
	"context"
	"path"
	"strings"

	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/gma1k/podtrace/internal/logger"
)

// envCRIEndpoint names the node's container runtime socket explicitly.
const envCRIEndpoint = "PODTRACE_CRI_ENDPOINT"

// Directories the container runtimes keep their CRI socket in.
const (
	containerdSocketDir = "/run/containerd"
	crioSocketDir       = "/run/crio"
	k3sSocketDir        = "/run/k3s/containerd"
	microK8sSocketDir   = "/var/snap/microk8s/common/run"
)

const microK8sNodeLabel = "microk8s.io/cluster"

// runtimeSocketDir returns the directory on the node that holds its CRI
// socket.
func runtimeSocketDir(ctx context.Context, clientset kubernetes.Interface, nodeName string) string {
	node, err := clientset.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if err != nil {
		logger.Debug("Could not read the node's container runtime; assuming containerd",
			zap.String("node", nodeName), zap.Error(err))
		return containerdSocketDir
	}
	info := node.Status.NodeInfo
	if strings.HasPrefix(info.ContainerRuntimeVersion, "cri-o://") {
		return crioSocketDir
	}
	if strings.Contains(info.KubeletVersion, "+k3s") || strings.Contains(info.KubeletVersion, "+rke2") {
		return k3sSocketDir
	}
	if _, ok := node.Labels[microK8sNodeLabel]; ok {
		return microK8sSocketDir
	}
	return containerdSocketDir
}

// criSocketPath returns the socket a CRI endpoint names, or "" when it is not
// a unix socket with an absolute path.
func criSocketPath(endpoint string) string {
	socket := strings.TrimPrefix(strings.TrimSpace(endpoint), "unix://")
	if !path.IsAbs(socket) {
		return ""
	}
	return path.Clean(socket)
}

// runtimeSocketMounts mounts the runtime's socket directory read-only at its
// own path, where the trace looks for it, and the explicitly named socket
// when there is one outside that directory.
func runtimeSocketMounts(dir, socket string) ([]corev1.Volume, []corev1.VolumeMount) {
	if dir == "" {
		dir = containerdSocketDir
	}
	volumes := []corev1.Volume{{
		Name:         "runtime-sock",
		VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: dir}},
	}}
	mounts := []corev1.VolumeMount{{Name: "runtime-sock", MountPath: dir, ReadOnly: true}}

	if socket == "" || strings.HasPrefix(socket, dir+"/") {
		return volumes, mounts
	}
	socketType := corev1.HostPathSocket
	volumes = append(volumes, corev1.Volume{
		Name:         "cri-endpoint",
		VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: socket, Type: &socketType}},
	})
	mounts = append(mounts, corev1.VolumeMount{Name: "cri-endpoint", MountPath: socket, ReadOnly: true})
	return volumes, mounts
}

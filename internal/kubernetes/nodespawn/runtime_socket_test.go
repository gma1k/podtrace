package nodespawn

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestRuntimeSocketDirFollowsTheNode(t *testing.T) {
	tests := []struct {
		name, runtime, kubelet string
		labels                 map[string]string
		want                   string
	}{
		{name: "containerd", runtime: "containerd://2.1.0", kubelet: "v1.35.0", want: "/run/containerd"},
		{name: "cri-o", runtime: "cri-o://1.34.1", kubelet: "v1.34.1", want: "/run/crio"},
		{name: "k3s", runtime: "containerd://2.1.0-k3s1", kubelet: "v1.35.0+k3s1", want: "/run/k3s/containerd"},
		{name: "rke2", runtime: "containerd://2.1.0-k3s1", kubelet: "v1.35.0+rke2r1", want: "/run/k3s/containerd"},
		{name: "microk8s", runtime: "containerd://1.7.0", kubelet: "v1.33.0", labels: map[string]string{"microk8s.io/cluster": "true"}, want: "/var/snap/microk8s/common/run"},
		{name: "docker", runtime: "docker://28.0.0", kubelet: "v1.35.0", want: "/run/containerd"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := fake.NewSimpleClientset(&corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: "n", Labels: tt.labels},
				Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{ContainerRuntimeVersion: tt.runtime, KubeletVersion: tt.kubelet}},
			})
			if got := runtimeSocketDir(context.Background(), client, "n"); got != tt.want {
				t.Errorf("runtimeSocketDir = %q, want %q", got, tt.want)
			}
		})
	}
	if got := runtimeSocketDir(context.Background(), fake.NewSimpleClientset(), "n"); got != "/run/containerd" {
		t.Errorf("unreadable node: runtimeSocketDir = %q, want containerd's", got)
	}
}

func hostPathMounts(t *testing.T, pod *corev1.Pod) map[string]string {
	t.Helper()
	hostPaths := map[string]string{}
	for _, v := range pod.Spec.Volumes {
		if v.HostPath != nil {
			hostPaths[v.Name] = v.HostPath.Path
		}
	}
	out := map[string]string{}
	for _, m := range pod.Spec.Containers[0].VolumeMounts {
		out[m.MountPath] = hostPaths[m.Name]
	}
	return out
}

func TestBuildPodSpecMountsOnlyTheNodesRuntimeSocket(t *testing.T) {
	t.Setenv("PODTRACE_CRI_ENDPOINT", "")
	opts := baseOpts()
	opts.RuntimeSocketDir = "/run/crio"
	pod, err := BuildPodSpec(opts)
	if err != nil {
		t.Fatal(err)
	}
	mounts := hostPathMounts(t, pod)
	if mounts["/run/crio"] != "/run/crio" {
		t.Errorf("mounts = %v, want /run/crio", mounts)
	}
	if _, ok := mounts["/run/containerd"]; ok {
		t.Error("containerd's directory is mounted on a CRI-O node")
	}
}

func TestBuildPodSpecMountsTheNamedCRIEndpoint(t *testing.T) {
	for endpoint, want := range map[string]struct{ mount, env string }{
		"unix:///run/cri-dockerd.sock":           {"/run/cri-dockerd.sock", "unix:///run/cri-dockerd.sock"},
		"/var/run/custom/cri.sock":               {"/var/run/custom/cri.sock", "unix:///var/run/custom/cri.sock"},
		"unix:///run/containerd/containerd.sock": {"", "unix:///run/containerd/containerd.sock"},
		"tcp://user:secret@127.0.0.1:1234":       {},
	} {
		t.Run(endpoint, func(t *testing.T) {
			t.Setenv("PODTRACE_CRI_ENDPOINT", endpoint)
			if got := ForwardsEnv("PODTRACE_CRI_ENDPOINT"); got != (want.env != "") {
				t.Errorf("ForwardsEnv = %v for %q", got, endpoint)
			}
			pod, err := BuildPodSpec(baseOpts())
			if err != nil {
				t.Fatal(err)
			}
			forwarded := ""
			for _, e := range pod.Spec.Containers[0].Env {
				if e.Name == "PODTRACE_CRI_ENDPOINT" {
					forwarded = e.Value
				}
			}
			if forwarded != want.env {
				t.Errorf("PODTRACE_CRI_ENDPOINT = %q, want %q", forwarded, want.env)
			}
			var socket *corev1.HostPathVolumeSource
			for _, v := range pod.Spec.Volumes {
				if v.Name == "cri-endpoint" {
					socket = v.HostPath
				}
			}
			if want.mount == "" {
				if socket != nil {
					t.Errorf("mounted %q for an endpoint that needs no mount", socket.Path)
				}
				return
			}
			if hostPathMounts(t, pod)[want.mount] != want.mount || socket == nil || *socket.Type != corev1.HostPathSocket {
				t.Errorf("mounts = %v, want the socket %s", hostPathMounts(t, pod), want.mount)
			}
		})
	}
}

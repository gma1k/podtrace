package nodespawn

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/cli-runtime/pkg/genericiooptions"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"

	pkgkube "github.com/gma1k/podtrace/internal/kubernetes"
)

func runningPodOn(node string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "api-" + node},
		Spec:       corev1.PodSpec{NodeName: node, Containers: []corev1.Container{{Name: "main"}}},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "main", ContainerID: "containerd://" + strings.Repeat("a", 64),
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}},
		},
	}
}

func selectPodsByName(cs *fake.Clientset) {
	cs.PrependReactor("list", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		name, ok := a.(k8stesting.ListAction).GetListRestrictions().Fields.RequiresExactMatch("metadata.name")
		if !ok {
			return false, nil, nil
		}
		obj, err := cs.Tracker().Get(corev1.SchemeGroupVersion.WithResource("pods"), a.GetNamespace(), name)
		if err != nil {
			return true, nil, err
		}
		return true, &corev1.PodList{Items: []corev1.Pod{*obj.(*corev1.Pod)}}, nil
	})
}

func exportAcrossNodes(t *testing.T, format string, nodes []string, stream func(node string) string) (string, error) {
	t.Helper()
	useClassicListWatch(t)
	cs := fake.NewClientset()
	names := make([]string, 0, len(nodes))
	for _, node := range nodes {
		pod := runningPodOn(node)
		if _, err := cs.CoreV1().Pods("shop").Create(context.Background(), pod, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		names = append(names, pod.Name)
	}
	runningOnCreate(cs)
	selectPodsByName(cs)
	orig := attachToPod
	attachToPod = func(ctx context.Context, _ *rest.Config, c kubernetes.Interface, pod *corev1.Pod, streams genericiooptions.IOStreams) (bool, error) {
		if _, err := io.WriteString(streams.Out, stream(TargetNodeName(pod))); err != nil {
			return false, err
		}
		p, err := c.CoreV1().Pods(pod.Namespace).Get(ctx, pod.Name, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{
			Name:  "podtrace",
			State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{}},
		}}
		_, err = c.CoreV1().Pods(pod.Namespace).UpdateStatus(ctx, p, metav1.UpdateOptions{})
		return false, err
	}
	t.Cleanup(func() { attachToPod = orig })

	var out bytes.Buffer
	err := Run(context.Background(), RunOptions{
		Clientset:      cs,
		RestConfig:     &rest.Config{},
		Selection:      pkgkube.TargetSelection{DefaultNamespace: "shop", Pods: names},
		Image:          "ghcr.io/gma1k/podtrace:test",
		BuildChildArgs: func(string, []PodRef) []string { return nil },
		Streams:        genericiooptions.IOStreams{Out: &out, ErrOut: io.Discard},
		ExportFormat:   format,
	})
	return out.String(), err
}

func TestAJSONExportAcrossNodesIsOneDocumentKeyedByNode(t *testing.T) {
	out, err := exportAcrossNodes(t, "json", []string{"node-a", "node-b"}, func(node string) string {
		return "{\n  \"summary\": {\"total_events\": 7},\n  \"from\": \"" + node + "\"\n}\n"
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Nodes map[string]struct {
			From    string         `json:"from"`
			Summary map[string]int `json:"summary"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("the export is not one JSON document: %v\n%s", err, out)
	}
	for _, node := range []string{"node-a", "node-b"} {
		if got := doc.Nodes[node]; got.From != node || got.Summary["total_events"] != 7 {
			t.Errorf("%s = %+v, want its own report", node, got)
		}
	}
}

func TestACSVExportAcrossNodesHasOneHeaderAndANodeColumn(t *testing.T) {
	out, err := exportAcrossNodes(t, " CSV ", []string{"node-a", "node-b"}, func(node string) string {
		return "timestamp,target\n1,\"two\nlines of " + node + "\"\n2,plain\n"
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("the export is not one CSV document: %v\n%s", err, out)
	}
	if len(rows) != 5 || strings.Join(rows[0], ",") != "node,timestamp,target" {
		t.Fatalf("rows = %q, want one header and two records per node", rows)
	}
	perNode := map[string]int{}
	for _, row := range rows[1:] {
		perNode[row[0]]++
		if row[1] == "1" && row[2] != "two\nlines of "+row[0] {
			t.Errorf("record %q is attributed to the wrong node", row)
		}
	}
	if perNode["node-a"] != 2 || perNode["node-b"] != 2 {
		t.Errorf("records per node = %v, want 2 each", perNode)
	}
}

func TestANodeWithoutAReportFailsTheExportButKeepsTheOthers(t *testing.T) {
	out, err := exportAcrossNodes(t, "json", []string{"node-a", "node-b"}, func(node string) string {
		if node == "node-b" {
			return ""
		}
		return `{"summary":{"total_events":7}}`
	})
	if err == nil || !strings.Contains(err.Error(), "node node-b delivered no JSON report") {
		t.Errorf("err = %v, want it to name node-b", err)
	}
	if out != "" && (!json.Valid([]byte(out)) || strings.Contains(out, "node-b")) {
		t.Errorf("output = %q, want only node-a's report", out)
	}
}

func TestASingleNodeExportIsPassedThroughUnchanged(t *testing.T) {
	const report = "{\"summary\":{}}\n"
	out, err := exportAcrossNodes(t, "json", []string{"node-a"}, func(string) string { return report })
	if err != nil || out != report {
		t.Errorf("output = %q, err = %v; want %q", out, err, report)
	}
}

func TestAJSONReportIsFoundBetweenLogLines(t *testing.T) {
	var out bytes.Buffer
	m := newExportMerger(&out)
	w := m.forNode("json", "node-a")
	_, _ = io.WriteString(w, "{\"level\":\"info\",\"msg\":\"started\"}\n{\"summary\":{\"total_events\":7}}\n")
	if err := w.finish(); err != nil {
		t.Fatal(err)
	}
	if err := m.close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "total_events") || strings.Contains(out.String(), "started") {
		t.Errorf("output = %s, want the report and not the log line", out.String())
	}
}

func TestACSVRecordSplitAcrossWritesStaysWhole(t *testing.T) {
	var out bytes.Buffer
	w := newExportMerger(&out).forNode("csv", "node-a")
	for _, part := range []string{"a,", "b\n1,\"x", "\ny\"", "\n"} {
		_, _ = io.WriteString(w, part)
	}
	if err := w.finish(); err != nil {
		t.Fatal(err)
	}
	if want := "node,a,b\nnode-a,1,\"x\ny\"\n"; out.String() != want {
		t.Errorf("output = %q, want %q", out.String(), want)
	}
}

func TestACSVExportReportsAMissingReportAndAFailedWrite(t *testing.T) {
	if err := newExportMerger(io.Discard).forNode("csv", "node-a").finish(); err == nil {
		t.Error("a node that wrote nothing is not reported")
	}
	full := errors.New("disk full")
	w := newExportMerger(refusingWriter{full}).forNode("csv", "node-a")
	if _, err := io.WriteString(w, "a,b\n"); !errors.Is(err, full) {
		t.Errorf("write err = %v, want %v", err, full)
	}
	if err := w.finish(); !errors.Is(err, full) {
		t.Errorf("finish err = %v, want %v", err, full)
	}
}

type refusingWriter struct{ err error }

func (w refusingWriter) Write([]byte) (int, error) { return 0, w.err }

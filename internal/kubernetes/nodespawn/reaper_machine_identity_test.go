package nodespawn

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func useMachineID(t *testing.T, id string) {
	t.Helper()
	saved := MachineID
	MachineID = func() string { return id }
	t.Cleanup(func() { MachineID = saved })
}

func podExists(t *testing.T, cs *fake.Clientset, name string) bool {
	t.Helper()
	_, err := cs.CoreV1().Pods("ns1").Get(context.Background(), name, metav1.GetOptions{})
	return err == nil
}

func TestTwoMacsWithTheSameHostnameDoNotReapEachOthersLivePods(t *testing.T) {
	useLocalOwnerIdentity(t, "", "")
	useMachineID(t, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	theirs := reapPod("theirs", "MacBook-Pro.local", 4242)
	theirs.Labels[LabelOwnerMachine] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	mine := reapPod("mine", "MacBook-Pro.local", 4242)
	mine.Labels[LabelOwnerMachine] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cs := fake.NewClientset(theirs, mine)

	reaped, err := reapStaleWithLiveness(context.Background(), cs, "ns1", "MacBook-Pro.local", func(int) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	if reaped != 1 || !podExists(t, cs, "theirs") || podExists(t, cs, "mine") {
		t.Fatalf("reaped %d; theirs kept=%v mine kept=%v, want only mine reaped", reaped, podExists(t, cs, "theirs"), podExists(t, cs, "mine"))
	}
}

func TestAPodNothingTiesToThisMachineWaitsForExpiry(t *testing.T) {
	useLocalOwnerIdentity(t, "", "")
	useMachineID(t, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	young := reapPodFull("young", 4242, "", 10*time.Minute, nil)
	delete(young.Labels, LabelOwnerMachine)
	old := reapPodFull("old", 4242, "", ReaperMaxAge+time.Hour, nil)
	delete(old.Labels, LabelOwnerMachine)
	cs := fake.NewClientset(young, old)

	if _, err := reapStaleWithLiveness(context.Background(), cs, "ns1", "", func(int) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if !podExists(t, cs, "young") {
		t.Error("a pod no label ties to this machine was reaped on a local liveness verdict")
	}
	if podExists(t, cs, "old") {
		t.Error("an expired pod was not reaped")
	}
}

func TestALinuxPodFromAnOlderCLIIsStillReapedByBootID(t *testing.T) {
	useLocalOwnerIdentity(t, "boot", "")
	useMachineID(t, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	legacy := reapPodFull("legacy", 4242, "boot", 10*time.Minute, nil)
	delete(legacy.Labels, LabelOwnerMachine)
	cs := fake.NewClientset(legacy)

	reaped, err := reapStaleWithLiveness(context.Background(), cs, "ns1", "", func(int) bool { return false })
	if err != nil || reaped != 1 {
		t.Fatalf("reaped %d (err %v), want the legacy orphan", reaped, err)
	}
}

func TestSpawnedByThisMachine(t *testing.T) {
	cases := []struct {
		name              string
		labels            map[string]string
		machineID, bootID string
		want              bool
	}{
		{"matching machine", map[string]string{LabelOwnerMachine: "m1"}, "m1", "", true},
		{"other machine", map[string]string{LabelOwnerMachine: "m2"}, "m1", "b", false},
		{"machine label but no local id", map[string]string{LabelOwnerMachine: "m1"}, "", "b", false},
		{"machine label wins over boot id", map[string]string{LabelOwnerMachine: "m2", LabelOwnerBootID: "b"}, "m1", "b", false},
		{"legacy matching boot", map[string]string{LabelOwnerBootID: "b"}, "m1", "b", true},
		{"legacy other boot", map[string]string{LabelOwnerBootID: "c"}, "m1", "b", false},
		{"legacy without local boot", map[string]string{LabelOwnerBootID: "b"}, "m1", "", false},
		{"no identity", map[string]string{}, "m1", "b", false},
	}
	for _, c := range cases {
		if got := spawnedByThisMachine(c.labels, c.machineID, c.bootID); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestSpawnPodsRecordTheirOwnersMachine(t *testing.T) {
	useMachineID(t, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	pod, err := BuildPodSpec(PodSpecOptions{NodeName: "n1", Namespace: "ns1", Image: "img", OwnerPID: 7})
	if err != nil {
		t.Fatal(err)
	}
	if got := pod.Labels[LabelOwnerMachine]; got != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("owner machine label = %q", got)
	}

	useMachineID(t, "")
	pod, err = BuildPodSpec(PodSpecOptions{NodeName: "n1", Namespace: "ns1", Image: "img", OwnerPID: 7})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pod.Labels[LabelOwnerMachine]; ok {
		t.Fatal("an empty machine ID was stamped")
	}
}

func TestPersistentMachineIDIsCreatedOnceAndKept(t *testing.T) {
	base := t.TempDir()
	dir := func() (string, error) { return base, nil }

	first := persistentMachineID(dir)
	if len(first) != 32 {
		t.Fatalf("machine ID = %q, want 32 hex characters", first)
	}
	if again := persistentMachineID(dir); again != first {
		t.Fatalf("second read = %q, want %q", again, first)
	}
	info, err := os.Stat(filepath.Join(base, machineIDDirectory, machineIDFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("machine-id mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestPersistentMachineIDReplacesACorruptFile(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, machineIDDirectory, machineIDFile)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("not-an-id\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	id := persistentMachineID(func() (string, error) { return base, nil })
	if len(id) != 32 {
		t.Fatalf("machine ID = %q after a corrupt file", id)
	}
	if again := persistentMachineID(func() (string, error) { return base, nil }); again != id {
		t.Fatalf("replacement was not kept: %q then %q", id, again)
	}
}

func TestPersistentMachineIDLeavesAnUnfinishedFileAlone(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, machineIDDirectory, machineIDFile)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if id := persistentMachineID(func() (string, error) { return base, nil }); id != "" {
		t.Fatalf("machine ID = %q, want empty while another CLI is still writing the file", id)
	}
}

func TestPersistentMachineIDWithoutAConfigDirectory(t *testing.T) {
	if id := persistentMachineID(func() (string, error) { return "", errors.New("no home") }); id != "" {
		t.Errorf("machine ID = %q without a config directory", id)
	}
	if id := persistentMachineID(func() (string, error) { return "", nil }); id != "" {
		t.Errorf("machine ID = %q for an empty config directory", id)
	}
	file := filepath.Join(t.TempDir(), "plain-file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if id := persistentMachineID(func() (string, error) { return file, nil }); id != "" {
		t.Errorf("machine ID = %q when the config directory is a file", id)
	}
}

type brokenMachineIDWriter struct{ writeErr, closeErr error }

func (w brokenMachineIDWriter) Write([]byte) (int, error) { return 0, w.writeErr }
func (w brokenMachineIDWriter) Close() error              { return w.closeErr }

func useCreateMachineIDFile(t *testing.T, create func(*os.Root) (io.WriteCloser, error)) {
	t.Helper()
	saved := createMachineIDFile
	createMachineIDFile = create
	t.Cleanup(func() { createMachineIDFile = saved })
}

func TestTheProductionMachineIDLivesInTheUserConfigDirectory(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", base)
	id := productionMachineID()
	data, err := os.ReadFile(filepath.Join(base, machineIDDirectory, machineIDFile))
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 32 || strings.TrimSpace(string(data)) != id {
		t.Fatalf("machine ID %q, file %q", id, data)
	}
}

func TestPersistentMachineIDAdoptsTheIDAConcurrentCLIWrote(t *testing.T) {
	const theirs = "fedcba9876543210fedcba9876543210"
	useCreateMachineIDFile(t, func(root *os.Root) (io.WriteCloser, error) {
		if err := root.WriteFile(machineIDFile, []byte(theirs+"\n"), 0o600); err != nil {
			return nil, err
		}
		return nil, fs.ErrExist
	})
	if id := persistentMachineID(func() (string, error) { return t.TempDir(), nil }); id != theirs {
		t.Fatalf("machine ID = %q, want the concurrent writer's %q", id, theirs)
	}
}

func TestPersistentMachineIDGivesUpWhenItCannotWriteTheFile(t *testing.T) {
	cases := map[string]func(*os.Root) (io.WriteCloser, error){
		"create fails": func(*os.Root) (io.WriteCloser, error) { return nil, errors.New("read-only file system") },
		"write fails": func(*os.Root) (io.WriteCloser, error) {
			return brokenMachineIDWriter{writeErr: errors.New("disk full")}, nil
		},
		"close fails": func(*os.Root) (io.WriteCloser, error) {
			return brokenMachineIDWriter{closeErr: errors.New("io error")}, nil
		},
	}
	for name, create := range cases {
		t.Run(name, func(t *testing.T) {
			useCreateMachineIDFile(t, create)
			if id := persistentMachineID(func() (string, error) { return t.TempDir(), nil }); id != "" {
				t.Fatalf("machine ID = %q, want empty when it cannot be kept", id)
			}
		})
	}
}

func TestPersistentMachineIDWithAnUnreadableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any directory")
	}
	base := t.TempDir()
	directory := filepath.Join(base, machineIDDirectory)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(directory, 0o700) })
	if id := persistentMachineID(func() (string, error) { return base, nil }); id != "" {
		t.Fatalf("machine ID = %q from an unreadable directory", id)
	}
}

func TestParseMachineIDNeedsThirtyTwoHexCharacters(t *testing.T) {
	cases := map[string]bool{
		"0123456789abcdef0123456789abcdef\n": true,
		"0123456789abcdef0123456789abcdeg":   false,
		"0123456789abcdef":                   false,
		"":                                   false,
	}
	for data, want := range cases {
		if _, ok := parseMachineID([]byte(data)); ok != want {
			t.Errorf("parseMachineID(%q) ok = %v, want %v", data, ok, want)
		}
	}
}

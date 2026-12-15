//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
)

const (
	sqliteGateDatabase = "PODTRACE_SQLITE_GATE_DB"
	sqliteGateHolder   = `import os, sqlite3, time; c = sqlite3.connect(os.environ["PODTRACE_SQLITE_GATE_DB"], isolation_level=None); c.execute("create table if not exists t(x)"); c.execute("begin exclusive"); c.execute("insert into t values(1)"); print("locked", flush=True); time.sleep(2); c.execute("commit")`
	sqliteGateWriter   = `import os, sqlite3; c = sqlite3.connect(os.environ["PODTRACE_SQLITE_GATE_DB"], timeout=5, isolation_level=None); c.execute("insert into t values(2)")`
)

func withSQLiteGateDatabase(cmd *exec.Cmd, db string) *exec.Cmd {
	cmd.Env = append(os.Environ(), sqliteGateDatabase+"="+db)
	return cmd
}

func TestKernelSQLiteCallsOfUntargetedProcessesLeaveNoState(t *testing.T) {
	_, lib := hostSQLite(t)
	target := newFSWorker(t, "sqlite-gate")
	tr := fsTracer(t, "fentry", target)
	exe, err := link.OpenExecutable(lib)
	if err != nil {
		t.Fatal(err)
	}
	for _, symbol := range []string{"sqlite3_step", "sqlite3_exec", "sqlite3_prepare_v2"} {
		attachLibraryProbe(t, tr, exe, symbol, "uretprobe_sqlite_lock_exit", true)
		attachLibraryProbe(t, tr, exe, symbol, "uprobe_sqlite_lock_enter", false)
	}
	db := filepath.Join(t.TempDir(), "gate.db")

	hold := withSQLiteGateDatabase(exec.Command("python3", "-c", sqliteGateHolder), db)
	stdout, err := hold.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := hold.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hold.Wait() })
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || strings.TrimSpace(line) != "locked" {
		t.Fatalf("holder did not take the lock: %q %v", line, err)
	}
	wait := withSQLiteGateDatabase(exec.Command("python3", "-c", sqliteGateWriter), db)
	if err := wait.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wait.Wait() })
	time.Sleep(500 * time.Millisecond)

	var key uint64
	var value []byte
	entries := 0
	iter := tr.collection.Maps["sqlite_calls"].Iterate()
	for iter.Next(&key, &value) {
		entries++
	}
	if err := iter.Err(); err != nil {
		t.Fatal(err)
	}
	if entries != 0 {
		t.Errorf("sqlite_calls holds %d entries while only untargeted processes wait on the lock", entries)
	}
}

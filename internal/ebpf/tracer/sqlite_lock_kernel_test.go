//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"github.com/gma1k/podtrace/internal/events"
)

const sqliteHolderScript = `import sqlite3, sys, time
c = sqlite3.connect(sys.argv[1], isolation_level=None)
c.execute("create table if not exists t(x)")
c.execute("begin exclusive")
c.execute("insert into t values(1)")
print("locked", flush=True)
time.sleep(float(sys.argv[2]))
c.execute("commit")
`

const sqliteWriterScript = `import sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=float(sys.argv[2]), isolation_level=None)
try:
    c.execute("insert into t values(2)")
    print("ok")
except sqlite3.OperationalError as e:
    print("busy", e)
`

var sqliteLockLibraries = []string{"/lib/x86_64-linux-gnu/libsqlite3.so.0", "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0"}

func hostSQLite(t *testing.T) (python, lib string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3 here")
	}
	if err := exec.Command(python, "-c", "import sqlite3").Run(); err != nil {
		t.Skip("python3 has no sqlite3 module")
	}
	for _, p := range sqliteLockLibraries {
		if _, err := os.Stat(p); err == nil {
			return python, p
		}
	}
	t.Skip("no libsqlite3 here")
	return "", ""
}

type sqliteLockWaits struct {
	mu    sync.Mutex
	byPID map[uint32][]*events.Event
}

func (w *sqliteLockWaits) of(pid int) []*events.Event {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]*events.Event(nil), w.byPID[uint32(pid)]...)
}

func startSQLiteLockTracer(t *testing.T, lib string) *sqliteLockWaits {
	t.Helper()
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("cannot raise memlock: %v", err)
	}
	tr, err := NewTracer()
	if err != nil {
		t.Skipf("cannot load the podtrace object here: %v", err)
	}
	t.Cleanup(func() { _ = tr.Stop() })
	exe, err := link.OpenExecutable(lib)
	if err != nil {
		t.Fatal(err)
	}
	for _, symbol := range []string{"sqlite3_step", "sqlite3_exec", "sqlite3_prepare_v2"} {
		attachLibraryProbe(t, tr, exe, symbol, "uretprobe_sqlite_lock_exit", true)
		attachLibraryProbe(t, tr, exe, symbol, "uprobe_sqlite_lock_enter", false)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ch := make(chan *events.Event, 1<<16)
	waits := &sqliteLockWaits{byPID: map[uint32][]*events.Event{}}
	go func() {
		for {
			select {
			case ev := <-ch:
				if ev.Type == events.EventDBLockWait {
					waits.mu.Lock()
					waits.byPID[ev.PID] = append(waits.byPID[ev.PID], ev)
					waits.mu.Unlock()
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	if err := tr.Start(ctx, ch); err != nil {
		t.Fatalf("Start: %v", err)
	}
	return waits
}

func writeScript(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runSQLiteWriter(t *testing.T, python, script, db, timeout string) (int, string) {
	t.Helper()
	cmd := exec.Command(python, script, db, timeout)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("writer with timeout %s: %v %s", timeout, err, out)
	}
	return cmd.Process.Pid, strings.TrimSpace(string(out))
}

func TestKernelSQLiteLockWaitsAreMeasuredByOutcome(t *testing.T) {
	python, lib := hostSQLite(t)
	waits := startSQLiteLockTracer(t, lib)
	holder := writeScript(t, "holder.py", sqliteHolderScript)
	writer := writeScript(t, "writer.py", sqliteWriterScript)
	db := filepath.Join(t.TempDir(), "lock.db")

	setup := exec.Command(python, "-c", "import sqlite3,sys; sqlite3.connect(sys.argv[1]).execute('create table t(x)')", db)
	if out, err := setup.CombinedOutput(); err != nil {
		t.Fatalf("create database: %v %s", err, out)
	}
	quietPID, quietOut := runSQLiteWriter(t, python, writer, db, "5")
	if quietOut != "ok" {
		t.Fatalf("the uncontended writer said %q", quietOut)
	}

	hold := exec.Command(python, holder, db, "2")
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

	type result struct {
		pid int
		out string
	}
	run := func(timeout string, into *result, wg *sync.WaitGroup) {
		defer wg.Done()
		into.pid, into.out = runSQLiteWriter(t, python, writer, db, timeout)
	}
	var waiter, shortTimeout, noTimeout result
	var wg sync.WaitGroup
	wg.Add(3)
	go run("5", &waiter, &wg)
	go run("0.3", &shortTimeout, &wg)
	go run("0", &noTimeout, &wg)
	wg.Wait()
	time.Sleep(time.Second)

	if waiter.out != "ok" || !strings.HasPrefix(shortTimeout.out, "busy") || !strings.HasPrefix(noTimeout.out, "busy") {
		t.Fatalf("writers said %q, %q, %q; want ok, busy, busy", waiter.out, shortTimeout.out, noTimeout.out)
	}

	if got := waits.of(quietPID); len(got) != 0 {
		t.Errorf("an uncontended write reported %d lock waits", len(got))
	}

	acquired := waits.of(waiter.pid)
	if len(acquired) != 1 || acquired[0].DBLockOutcome() != events.DBLockAcquired {
		t.Fatalf("the waiting writer reported %v, want one acquired wait", outcomes(acquired))
	}
	if wait := acquired[0].Latency(); wait < 500*time.Millisecond || wait > 3*time.Second {
		t.Errorf("the waiting writer waited %v, want most of the 2s the lock was held", wait)
	}
	if acquired[0].DBLockSystem() != events.DBLockSystemSQLite || acquired[0].Error != 0 {
		t.Errorf("system %q error %d, want sqlite without an error", acquired[0].DBLockSystem(), acquired[0].Error)
	}

	gaveUp := waits.of(shortTimeout.pid)
	if len(gaveUp) != 1 || gaveUp[0].DBLockOutcome() != events.DBLockBusy || gaveUp[0].Error != 5 {
		t.Fatalf("the short-timeout writer reported %v, want one busy wait with SQLITE_BUSY", outcomes(gaveUp))
	}
	if wait := gaveUp[0].Latency(); wait < 200*time.Millisecond || wait > time.Second {
		t.Errorf("the short-timeout writer waited %v, want about its 300ms busy timeout", wait)
	}

	refused := waits.of(noTimeout.pid)
	if len(refused) != 1 || refused[0].DBLockOutcome() != events.DBLockBusy || refused[0].Latency() != 0 {
		t.Fatalf("the writer without a busy timeout reported %v, want one busy call at zero wait", outcomes(refused))
	}
}

func outcomes(evs []*events.Event) []string {
	out := make([]string, 0, len(evs))
	for _, e := range evs {
		out = append(out, e.DBLockOutcome()+"@"+e.Latency().String())
	}
	return out
}

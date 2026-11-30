package ebpf

import (
	"os/exec"
	"strings"
	"testing"
)

const sqliteRulesHarness = `#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sqlite_rules.h"

int main(int argc, char **argv)
{
	for (int i = 1; i < argc; i++) {
		char *f[4] = {0};
		int n = 0;
		for (char *tok = argv[i]; tok && n < 4; n++) {
			f[n] = tok;
			tok = strchr(tok, ',');
			if (tok)
				*tok++ = '\0';
		}
		switch (f[0][0]) {
		case 'o':
			printf("%u", sqlite_lock_outcome(strtoll(f[1], NULL, 10)));
			break;
		case 'w':
			printf("%d", sqlite_lock_wait_seen(strtoull(f[1], NULL, 10), (unsigned)strtoul(f[2], NULL, 10)));
			break;
		case 'n':
			printf("%d", sqlite_call_is_nested(strtoull(f[1], NULL, 10), strtoull(f[2], NULL, 10),
							   (unsigned)strtoul(f[3], NULL, 10)));
			break;
		}
	}
	putchar('\n');
	return 0;
}
`

type sqliteRuleCase struct {
	name string
	args string
	want string
}

func runSQLiteRules(t *testing.T, cases []sqliteRuleCase) {
	t.Helper()
	bin := buildNativeHarness(t, sqliteRulesHarness)
	args := make([]string, len(cases))
	for i, tc := range cases {
		args[i] = tc.args
	}
	out, err := exec.Command(bin, args...).Output()
	if err != nil {
		t.Fatalf("run harness: %v", err)
	}
	got := strings.TrimSpace(string(out))
	if len(got) != len(cases) {
		t.Fatalf("harness returned %d results for %d cases: %q", len(got), len(cases), got)
	}
	for i, tc := range cases {
		if string(got[i]) != tc.want {
			t.Errorf("%s (%s) = %c, want %s", tc.name, tc.args, got[i], tc.want)
		}
	}
}

func TestSQLiteReturnCodesNameTheLockOutcome(t *testing.T) {
	runSQLiteRules(t, []sqliteRuleCase{
		{"SQLITE_OK", "o,0", "0"},
		{"SQLITE_ROW", "o,100", "0"},
		{"SQLITE_DONE", "o,101", "0"},
		{"SQLITE_ERROR is not a lock outcome", "o,1", "0"},
		{"SQLITE_BUSY", "o,5", "1"},
		{"SQLITE_BUSY_RECOVERY", "o,261", "1"},
		{"SQLITE_BUSY_SNAPSHOT", "o,517", "1"},
		{"SQLITE_BUSY_TIMEOUT", "o,773", "1"},
		{"SQLITE_LOCKED", "o,6", "2"},
		{"SQLITE_LOCKED_SHAREDCACHE", "o,262", "2"},
		{"SQLITE_IOERR_LOCK is an I/O error", "o,3850", "0"},
	})
}

func TestSQLiteCallIsReportedOnlyWhenItWaitedOrGaveUp(t *testing.T) {
	runSQLiteRules(t, []sqliteRuleCase{
		{"no sleep, got the lock", "w,0,0", "0"},
		{"slept, then got the lock", "w,1000000,0", "1"},
		{"gave up at once with SQLITE_BUSY", "w,0,1", "1"},
		{"gave up after sleeping", "w,5000000,1", "1"},
		{"SQLITE_LOCKED without a wait", "w,0,2", "1"},
	})
}

func TestSQLiteNestingFollowsTheStack(t *testing.T) {
	runSQLiteRules(t, []sqliteRuleCase{
		{"exec stepping inside itself", "n,8000,7000,1", "1"},
		{"a second level of nesting", "n,8000,6000,2", "1"},
		{"a new top-level call at the same depth of the stack", "n,8000,8000,1", "0"},
		{"a call higher up the stack after a missed return", "n,8000,9000,3", "0"},
		{"no call in progress", "n,0,7000,0", "0"},
		{"runaway depth from missed returns resets", "n,8000,1000,16", "0"},
	})
}

func TestSQLiteLockWaitIsMeasuredFromTheBusyHandlersSleeps(t *testing.T) {
	text := bpfSource(t, "sqlite_lock.c")
	for _, tp := range []string{
		`SEC("tracepoint/syscalls/sys_enter_nanosleep")`,
		`SEC("tracepoint/syscalls/sys_exit_nanosleep")`,
		`SEC("tracepoint/syscalls/sys_enter_clock_nanosleep")`,
		`SEC("tracepoint/syscalls/sys_exit_clock_nanosleep")`,
	} {
		if !strings.Contains(text, tp) {
			t.Errorf("sqlite_lock.c has no %s; a busy handler sleeping through it would go unmeasured", tp)
		}
	}
	if !strings.Contains(functionBody(t, text, "sqlite_sleep_end"), "call->slept_ns += now - call->sleep_start_ns;") {
		t.Fatal("a sleep inside a SQLite call must add to that call's wait")
	}
	if !strings.Contains(functionBody(t, text, "sqlite_sleep_begin"), "if (call)") {
		t.Fatal("a sleep outside a SQLite call must not start a measurement")
	}
}

func TestSQLiteLockWaitIsReportedOncePerOutermostCall(t *testing.T) {
	text := bpfSource(t, "sqlite_lock.c")
	exit := functionBody(t, text, "uretprobe_sqlite_lock_exit")
	for _, want := range []string{
		"if (call->depth > 1) {",
		"bpf_map_delete_elem(&sqlite_calls, &id);",
		"s64 rc = PT_REGS_RC_INT(ctx);",
		"if (!sqlite_lock_wait_seen(slept_ns, outcome))",
	} {
		if !strings.Contains(exit, want) {
			t.Errorf("uretprobe_sqlite_lock_exit lacks %q", want)
		}
	}
	if !strings.Contains(functionBody(t, text, "uprobe_sqlite_lock_enter"), "sqlite_call_is_nested(call->outer_sp, sp, call->depth)") {
		t.Fatal("a nested call must be told from a new one by the stack, or a missed return wedges the thread")
	}
	emit := functionBody(t, text, "sqlite_lock_emit")
	if !strings.Contains(emit, "if (agg_absorbed(e, 0))") {
		t.Fatal("lock waits must reach the kernel aggregation table, or bypass mode loses them")
	}
	if !strings.Contains(emit, "e->tcp_state = outcome | (DB_LOCK_SYSTEM_SQLITE << 8);") {
		t.Fatal("the event must carry its outcome and database system for the metric labels")
	}
	if !strings.Contains(bpfSource(t, "agg.h"), "variant = AGG_VARIANT(e->tcp_state & 0xff, (e->tcp_state >> 8) & 0xff, e->error != 0);") {
		t.Fatal("the kernel row must keep the outcome and database system apart")
	}
	if block, ok := mapBlock(bpfSource(t, "maps.h"), "sqlite_calls"); !ok || !strings.Contains(block, "BPF_MAP_TYPE_LRU_HASH") {
		t.Fatal("sqlite_calls must be an LRU map, so a thread that died inside SQLite cannot leak its entry")
	}
}

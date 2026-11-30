package probes

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

type sqliteTarget struct {
	missing map[string]bool
	refuse  map[string]bool
	order   []string
	closed  []string
}

func (s *sqliteTarget) Uretprobe(symbol string, _ *ebpf.Program, _ *link.UprobeOptions) (link.Link, error) {
	if s.missing[symbol] {
		return nil, errors.New("symbol " + symbol + " not found")
	}
	s.order = append(s.order, "ret:"+symbol)
	return namedFakeLink{name: "ret:" + symbol, closed: &s.closed}, nil
}

func (s *sqliteTarget) Uprobe(symbol string, _ *ebpf.Program, _ *link.UprobeOptions) (link.Link, error) {
	if s.refuse[symbol] {
		return nil, errors.New("refused: " + symbol)
	}
	s.order = append(s.order, "entry:"+symbol)
	return namedFakeLink{name: "entry:" + symbol, closed: &s.closed}, nil
}

func sqliteLockCollection() *ebpf.Collection {
	return &ebpf.Collection{Programs: map[string]*ebpf.Program{
		"uprobe_sqlite_lock_enter":   {},
		"uretprobe_sqlite_lock_exit": {},
	}}
}

func TestSQLiteLockProbesCoverEveryLockTakingCall(t *testing.T) {
	target := &sqliteTarget{}
	links := attachSQLiteLockProbes(sqliteLockCollection(), target)
	if len(links) != 2*len(sqliteLockSymbols) {
		t.Fatalf("attached %d links, want an entry and a return for each of %d symbols", len(links), len(sqliteLockSymbols))
	}
	for _, symbol := range []string{"sqlite3_step", "sqlite3_exec", "sqlite3_prepare_v2", "sqlite3_prepare_v3"} {
		ret := slices.Index(target.order, "ret:"+symbol)
		entry := slices.Index(target.order, "entry:"+symbol)
		if ret < 0 || entry < 0 || ret > entry {
			t.Errorf("%s: return probe at %d, entry at %d; the return must come first", symbol, ret, entry)
		}
	}
}

func TestSQLiteLockProbesSkipSymbolsTheLibraryLacks(t *testing.T) {
	target := &sqliteTarget{missing: map[string]bool{"sqlite3_prepare16_v3": true, "sqlite3_prepare_v3": true}}
	links := attachSQLiteLockProbes(sqliteLockCollection(), target)
	if len(links) != 2*(len(sqliteLockSymbols)-2) {
		t.Fatalf("attached %d links, want the rest of the symbols", len(links))
	}
}

func TestASQLiteLockEntryThatCannotAttachReleasesItsReturnProbe(t *testing.T) {
	target := &sqliteTarget{refuse: map[string]bool{"sqlite3_exec": true}}
	attachSQLiteLockProbes(sqliteLockCollection(), target)
	if !slices.Equal(target.closed, []string{"ret:sqlite3_exec"}) {
		t.Errorf("closed %v; a return probe without its entry would never see a call begin", target.closed)
	}
}

func TestSQLiteLockProbesNeedBothPrograms(t *testing.T) {
	coll := &ebpf.Collection{Programs: map[string]*ebpf.Program{"uprobe_sqlite_lock_enter": {}}}
	if links := attachSQLiteLockProbes(coll, &sqliteTarget{}); links != nil {
		t.Errorf("attached %d links without the return program", len(links))
	}
}

func TestSQLiteLockProgramsAttachWithThePoolProbes(t *testing.T) {
	for _, prog := range []string{
		"uprobe_sqlite_lock_enter",
		"uretprobe_sqlite_lock_exit",
		"tracepoint_sqlite_nanosleep_enter",
		"tracepoint_sqlite_nanosleep_exit",
		"tracepoint_sqlite_clock_nanosleep_enter",
		"tracepoint_sqlite_clock_nanosleep_exit",
	} {
		if GroupForProbe(prog) != GroupPool {
			t.Errorf("%s is in group %q, want pool beside the SQLite prepare probes", prog, GroupForProbe(prog))
		}
	}
	var sleeps []string
	for _, tp := range tracepointProbes {
		if strings.HasPrefix(tp.prog, "tracepoint_sqlite_") {
			sleeps = append(sleeps, tp.event)
		}
	}
	slices.Sort(sleeps)
	want := []string{"sys_enter_clock_nanosleep", "sys_enter_nanosleep", "sys_exit_clock_nanosleep", "sys_exit_nanosleep"}
	if !slices.Equal(sleeps, want) {
		t.Errorf("sleep tracepoints = %v, want %v", sleeps, want)
	}
}

package safeelf

import (
	"bytes"
	"debug/dwarf"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestULEBRefusesNumbersLongerThanSixtyFourBitsNeed(t *testing.T) {
	ten := append(bytes.Repeat([]byte{0xff}, 9), 0x01)
	b := append(append([]byte{}, ten...), 7)
	if v, err := uleb(&b); err != nil || v != math.MaxUint64 || len(b) != 1 {
		t.Fatalf("a ten-byte number = %d, %v, rest %v", v, err, b)
	}
	b = append(bytes.Repeat([]byte{0x80}, 10), 0x01)
	if _, err := uleb(&b); !errors.Is(err, errOverlongLEB128) {
		t.Fatalf("an eleven-byte number: %v", err)
	}
	b = []byte{0x80, 0x80}
	if _, err := uleb(&b); !errors.Is(err, errLEB128Truncated) {
		t.Fatalf("a truncated number: %v", err)
	}
}

func TestAbbrevTableCostRefusesAnOverlongNumberAnywhere(t *testing.T) {
	long := bytes.Repeat([]byte{0x80}, 11)
	for name, abbrev := range map[string][]byte{
		"code":           append(append([]byte{}, long...), 1),
		"tag":            append(append([]byte{1}, long...), 1),
		"attribute":      append(append([]byte{1, 0x11, 0}, long...), 1),
		"form":           append(append([]byte{1, 0x11, 0, 0x03}, long...), 1),
		"implicit const": append(append([]byte{1, 0x11, 0, 0x03, 0x21}, long...), 1),
	} {
		if _, err := abbrevTableCost(abbrev, 0); !errors.Is(err, errOverlongLEB128) {
			t.Errorf("%s: abbrevTableCost = %v, want errOverlongLEB128", name, err)
		}
	}
}

func TestUnitsNamingOffsetsInsideOneLongNumberAreRefusedQuickly(t *testing.T) {
	const run, units = 1 << 20, 4096
	abbrev := append(bytes.Repeat([]byte{0x80}, run), 0)
	var info []byte
	for i := range units {
		info = append(info, unitV4(u32(length(i*(run/units))))...)
	}
	f := dwarfFile(t, elf.ET_EXEC, debugSections(abbrev, info)...)
	start := time.Now()
	if _, err := DWARF(f); !errors.Is(err, errOverlongLEB128) {
		t.Fatalf("DWARF = %v, want errOverlongLEB128", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("refusing %d units inside a %d-byte number took %v", units, run, elapsed)
	}
}

func abbreviationWith(attributes int) []byte {
	abbrev := append([]byte{1, 0x11, 0}, bytes.Repeat([]byte{0x03, 0x19}, attributes)...)
	return append(abbrev, 0, 0, 0)
}

func TestAnAbbreviationWithMoreAttributesThanTheCapIsRefused(t *testing.T) {
	if _, err := abbrevTableCost(abbreviationWith(MaxDWARFAbbrevAttributes), 0); err != nil {
		t.Fatalf("%d attributes: %v", MaxDWARFAbbrevAttributes, err)
	}
	if _, err := abbrevTableCost(abbreviationWith(MaxDWARFAbbrevAttributes+1), 0); !errors.Is(err, errTooManyAttributes) {
		t.Fatalf("%d attributes: %v, want errTooManyAttributes", MaxDWARFAbbrevAttributes+1, err)
	}
	f := dwarfFile(t, elf.ET_EXEC, debugSections(abbreviationWith(MaxDWARFAbbrevAttributes+1), unitV4(0, 1))...)
	if _, err := DWARF(f); !errors.Is(err, errTooManyAttributes) {
		t.Fatalf("DWARF = %v, want errTooManyAttributes", err)
	}
}

func TestStringSectionsWithARunLongerThanAnyRealStringAreRefused(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit int
	}{
		{"str", MaxDWARFStringRun},
		{"line_str", MaxDWARFStringRun},
		{"info", MaxDWARFInfoRun},
	} {
		at := map[string][]byte{tc.name: append(bytes.Repeat([]byte{'a'}, tc.limit), 0)}
		if err := stringRunsWithinCap(at); err != nil {
			t.Errorf("%s: a run of %d bytes was refused: %v", tc.name, tc.limit, err)
		}
		at[tc.name] = bytes.Repeat([]byte{'a'}, tc.limit+1)
		if err := stringRunsWithinCap(at); !errors.Is(err, errDWARFRunTooLong) {
			t.Errorf("%s: a run of %d bytes: %v, want errDWARFRunTooLong", tc.name, tc.limit+1, err)
		}
	}
	f := dwarfFile(t, elf.ET_EXEC, append(debugSections(compileUnitAbbrev(), unitV4(0)),
		rawSection{name: ".debug_str", typ: elf.SHT_PROGBITS, data: bytes.Repeat([]byte{'s'}, MaxDWARFStringRun+1)})...)
	if _, err := DWARF(f); !errors.Is(err, errDWARFRunTooLong) {
		t.Fatalf("DWARF = %v, want errDWARFRunTooLong", err)
	}
}

func TestLongestNulFreeRun(t *testing.T) {
	for in, want := range map[string]int{"": 0, "\x00": 0, "ab\x00abcd\x00a": 4, "abc": 3, "\x00\x00abcde": 5} {
		if got := longestNulFreeRun([]byte(in)); got != want {
			t.Errorf("longestNulFreeRun(%q) = %d, want %d", in, got, want)
		}
	}
}

var (
	dwarfFixtureOnce sync.Once
	dwarfFixturePath string
	dwarfFixtureErr  error
)

func buildDWARFFixture() {
	if _, err := exec.LookPath("go"); err != nil {
		dwarfFixtureErr = err
		return
	}
	dir, err := os.MkdirTemp("", "safeelfdwarf")
	if err != nil {
		dwarfFixtureErr = err
		return
	}
	src := "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"fixture\") }\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		dwarfFixtureErr = err
		return
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fixture\n"), 0o600); err != nil {
		dwarfFixtureErr = err
		return
	}
	cmd := exec.Command("go", "build", "-o", "fixture", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		dwarfFixtureErr = fmt.Errorf("go build: %v\n%s", err, out)
		return
	}
	dwarfFixturePath = filepath.Join(dir, "fixture")
}

func executableDWARF(t *testing.T) (*elf.File, *dwarf.Data) {
	t.Helper()
	dwarfFixtureOnce.Do(buildDWARFFixture)
	if dwarfFixtureErr != nil {
		t.Skipf("cannot build a Go binary with DWARF: %v", dwarfFixtureErr)
	}
	f, err := elf.Open(dwarfFixturePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	d, err := f.DWARF()
	if err != nil {
		t.Fatal(err)
	}
	return f, d
}

func TestAReaderStopsOnceItsDataIsBudgetSpent(t *testing.T) {
	_, d := executableDWARF(t)
	r := BudgetedDWARF(d, 10, math.MaxInt64).Reader()
	read := 0
	for {
		e, err := r.Next()
		if errors.Is(err, errDWARFBudgetSpent) {
			break
		}
		if err != nil || e == nil {
			t.Fatalf("the walk ended after %d entries with %v before the budget", read, err)
		}
		read++
	}
	if read == 0 || read > 10 {
		t.Fatalf("read %d entries on a budget of 10 entries and fields", read)
	}
	r = BudgetedDWARF(d, math.MaxInt64, 1).Reader()
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Next(); !errors.Is(err, errDWARFBudgetSpent) {
		t.Fatalf("the walk went on after the compile unit's name spent the string budget: %v", err)
	}
}

func TestEveryReaderOfOneDataSharesItsBudget(t *testing.T) {
	_, d := executableDWARF(t)
	data := BudgetedDWARF(d, 4, math.MaxInt64)
	if _, err := data.Reader().Next(); err != nil {
		t.Fatal(err)
	}
	r := data.Reader()
	for range 4 {
		if _, err := r.Next(); err != nil {
			return
		}
	}
	t.Fatal("a second reader started on a full budget")
}

func TestTheBudgetCoversSeveralFullWalksOfRealDWARF(t *testing.T) {
	f, _ := executableDWARF(t)
	data, err := DWARF(f)
	if err != nil {
		t.Fatalf("DWARF refused the test binary: %v", err)
	}
	for walk := range 4 {
		r := data.Reader()
		for {
			e, err := r.Next()
			if err != nil {
				t.Fatalf("walk %d: %v", walk, err)
			}
			if e == nil {
				break
			}
		}
	}
	r := data.Reader()
	r.Seek(0)
	if e, err := r.Next(); err != nil || e == nil || e.Tag != dwarf.TagCompileUnit {
		t.Fatalf("after seeking back: %v %v", e, err)
	}
}

func TestWalkBudgetGrowsWithTheSections(t *testing.T) {
	work, stringBytes := walkBudgetFor(0, 0)
	if work != 1<<20 || stringBytes != 16<<20 {
		t.Fatalf("an empty file's budget = %d, %d", work, stringBytes)
	}
	work, stringBytes = walkBudgetFor(10<<20, 10<<20)
	if work != 21<<20 || stringBytes != 56<<20 {
		t.Fatalf("budget = %d, %d", work, stringBytes)
	}
}

func TestOneAbbreviationTableOverTheCostCapIsRefused(t *testing.T) {
	perAbbrev := uint64(abbrevEntryCost + MaxDWARFAbbrevAttributes*abbrevFieldCost)
	var abbrev []byte
	for code := 1; uint64(code-1)*perAbbrev <= MaxDWARFAbbrevCost; code++ {
		abbrev = binary.AppendUvarint(abbrev, uint64(code))
		abbrev = append(abbrev, 0x11, 0)
		abbrev = append(abbrev, bytes.Repeat([]byte{0x03, 0x19}, MaxDWARFAbbrevAttributes)...)
		abbrev = append(abbrev, 0, 0)
	}
	abbrev = append(abbrev, 0)
	cost, err := abbrevTableCost(abbrev, 0)
	if err != nil || cost <= MaxDWARFAbbrevCost {
		t.Fatalf("abbrevTableCost = %d, %v; want it to stop past the cap", cost, err)
	}
	f := dwarfFile(t, elf.ET_EXEC, debugSections(abbrev, unitV4(0))...)
	if _, err := DWARF(f); err == nil {
		t.Fatal("loaded an abbreviation table over the cost cap")
	}
}

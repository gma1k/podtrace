package safeelf

import (
	"bytes"
	"debug/elf"
	"debug/gosym"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"runtime"
	"testing"

	"github.com/gma1k/podtrace/internal/safeconv"
)

type pclnFunc struct {
	name  string
	entry uint64
}

type pclnLayout struct {
	name    string
	magic   uint32
	order   binary.ByteOrder
	ptrSize int
}

var pclnLayouts = []pclnLayout{
	{"go1.20 le 64", Go120PCLNTabMagic, binary.LittleEndian, 8},
	{"go1.18 be 64", Go118PCLNTabMagic, binary.BigEndian, 8},
	{"go1.18 le 32", Go118PCLNTabMagic, binary.LittleEndian, 4},
	{"go1.16 le 64", Go116PCLNTabMagic, binary.LittleEndian, 8},
	{"go1.16 be 32", Go116PCLNTabMagic, binary.BigEndian, 4},
	{"go1.2 le 64", Go12PCLNTabMagic, binary.LittleEndian, 8},
	{"go1.2 be 32", Go12PCLNTabMagic, binary.BigEndian, 4},
}

const pclnTextStart = 0x401000

const pclnRecordSize = 64

type pclnBuilder struct {
	layout pclnLayout
	data   []byte
}

func (b *pclnBuilder) put(at int, v uint64, size int) {
	if size == 8 {
		b.layout.order.PutUint64(b.data[at:], v)
		return
	}
	b.layout.order.PutUint32(b.data[at:], safeconv.Uint64ToUint32(v))
}

func (l pclnLayout) relative() bool {
	return l.magic == Go118PCLNTabMagic || l.magic == Go120PCLNTabMagic
}

func (l pclnLayout) fieldSize() int {
	if l.relative() {
		return 4
	}
	return l.ptrSize
}

func buildPCLN(l pclnLayout, funcs []pclnFunc, end uint64, names []byte, nameOffs []uint32) []byte {
	words := 1
	switch {
	case l.relative():
		words = 8
	case l.magic == Go116PCLNTabMagic:
		words = 7
	}
	fs := l.fieldSize()
	header := 8 + words*l.ptrSize
	functabLen := (2*len(funcs) + 1) * fs
	funcdata := header
	if l.magic == Go12PCLNTabMagic {
		funcdata = 0
	}
	functab := header
	filetab := functab + functabLen + 4
	records := filetab + 4
	nametab := records + len(funcs)*pclnRecordSize
	size := nametab + len(names) + 16
	b := &pclnBuilder{layout: l, data: make([]byte, size)}
	l.order.PutUint32(b.data, l.magic)
	b.data[6] = 1
	b.data[7] = byte(safeconv.IntToUint32(l.ptrSize) & 0xff)
	b.put(8, safeconv.IntToUint64(len(funcs)), l.ptrSize)
	switch words {
	case 8:
		b.put(8+3*l.ptrSize, safeconv.IntToUint64(nametab), l.ptrSize)
		for w := 4; w < 7; w++ {
			b.put(8+w*l.ptrSize, safeconv.IntToUint64(filetab), l.ptrSize)
		}
		b.put(8+7*l.ptrSize, safeconv.IntToUint64(funcdata), l.ptrSize)
	case 7:
		b.put(8+2*l.ptrSize, safeconv.IntToUint64(nametab), l.ptrSize)
		for w := 3; w < 6; w++ {
			b.put(8+w*l.ptrSize, safeconv.IntToUint64(filetab), l.ptrSize)
		}
		b.put(8+6*l.ptrSize, safeconv.IntToUint64(funcdata), l.ptrSize)
	}
	pc := func(v uint64) uint64 {
		if l.relative() {
			return v - pclnTextStart
		}
		return v
	}
	for i, fn := range funcs {
		record := records + i*pclnRecordSize
		b.put(functab+2*i*fs, pc(fn.entry), fs)
		b.put(functab+(2*i+1)*fs, safeconv.IntToUint64(record-funcdata), fs)
		b.put(record, pc(fn.entry), l.fieldSize())
		nameOff := nameOffs[i]
		if l.magic == Go12PCLNTabMagic {
			nameOff += safeconv.IntToUint32(len(b.data) - len(names) - 16)
		}
		l.order.PutUint32(b.data[record+l.fieldSize():], nameOff)
	}
	b.put(functab+2*len(funcs)*fs, pc(end), fs)
	l.order.PutUint32(b.data[functab+functabLen:], safeconv.IntToUint32(filetab))
	copy(b.data[size-len(names)-16:], names)
	return b.data
}

func namedPCLN(l pclnLayout, funcs []pclnFunc, end uint64) []byte {
	var names []byte
	offs := make([]uint32, len(funcs))
	for i, fn := range funcs {
		offs[i] = safeconv.IntToUint32(len(names))
		names = append(append(names, fn.name...), 0)
	}
	return buildPCLN(l, funcs, end, names, offs)
}

var sampleFuncs = []pclnFunc{
	{"main.main", 0x401000},
	{"runtime.main", 0x401040},
	{"crypto/tls.(*Conn).Write", 0x401100},
	{"runtime.main", 0x401200},
	{"main.mainly", 0x401300},
}

func TestGoFunctionsMatchGosymForEveryLayout(t *testing.T) {
	for _, l := range pclnLayouts {
		data := namedPCLN(l, sampleFuncs, 0x401400)
		g, err := ParseGoFunctions(data, pclnTextStart)
		if err != nil {
			t.Fatalf("%s: %v", l.name, err)
		}
		tbl, err := gosym.NewTable(nil, gosym.NewLineTable(data, pclnTextStart))
		if err != nil || len(tbl.Funcs) != len(sampleFuncs) {
			t.Fatalf("%s: gosym read %d functions, err %v", l.name, len(tbl.Funcs), err)
		}
		if g.Len() != len(tbl.Funcs) {
			t.Errorf("%s: %d functions, gosym %d", l.name, g.Len(), len(tbl.Funcs))
		}
		for _, fn := range sampleFuncs {
			want := tbl.LookupFunc(fn.name)
			entry, end, ok := g.Lookup(fn.name)
			if !ok || entry != want.Entry || end != want.End {
				t.Errorf("%s: Lookup(%s) = %#x-%#x %v, gosym %#x-%#x", l.name, fn.name, entry, end, ok, want.Entry, want.End)
			}
		}
		if _, _, ok := g.Lookup("main.mai"); ok {
			t.Errorf("%s: a prefix of a name matched", l.name)
		}
		if _, _, ok := g.Lookup("main.mainlyx"); ok {
			t.Errorf("%s: a name longer than every function matched", l.name)
		}
	}
}

func TestGoFunctionsMatchGosymOnTheTestBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("cannot find test executable: %v", err)
	}
	f, err := elf.Open(exe)
	if err != nil {
		t.Skipf("test executable is not ELF: %v", err)
	}
	defer func() { _ = f.Close() }()
	text := f.Section(".text")
	data, err := SectionData(f.Section(".gopclntab"))
	if err != nil || len(data) == 0 || text == nil {
		t.Skip("test executable has no .gopclntab")
	}
	g, err := ParseGoFunctions(data, text.Addr)
	if err != nil {
		t.Fatal(err)
	}
	tbl, err := gosym.NewTable(nil, gosym.NewLineTable(data, text.Addr))
	if err != nil {
		t.Fatal(err)
	}
	if g.Len() != len(tbl.Funcs) {
		t.Fatalf("%d functions, gosym %d", g.Len(), len(tbl.Funcs))
	}
	for i, fn := range tbl.Funcs {
		if !g.nameIs(g.nameOffs[i], fn.Name) || g.entries[i] != fn.Entry || g.entries[i+1] != fn.End {
			t.Fatalf("function %d differs from gosym's %s %#x-%#x", i, fn.Name, fn.Entry, fn.End)
		}
	}
	entry, end, ok := g.Lookup("runtime.main")
	if want := tbl.LookupFunc("runtime.main"); !ok || entry != want.Entry || end != want.End {
		t.Error("runtime.main resolved differently from gosym")
	}
	if g.Bytes() >= uint64(len(data)) {
		t.Errorf("the table holds %d bytes, no less than the %d-byte section", g.Bytes(), len(data))
	}
}

func TestFunctionsNamingOneLongRunAreNotCopied(t *testing.T) {
	const run = 4 << 20
	const count = 64
	names := append(bytes.Repeat([]byte{'A'}, run), 0)
	funcs := make([]pclnFunc, count)
	offs := make([]uint32, count)
	for i := range funcs {
		funcs[i] = pclnFunc{entry: pclnTextStart + uint64(i)*16}
		offs[i] = uint32(i)
	}
	data := buildPCLN(pclnLayouts[0], funcs, pclnTextStart+count*16, names, offs)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	g, err := ParseGoFunctions(data, pclnTextStart)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 2*run {
		t.Errorf("parsing %d functions naming one %d MiB run allocated %d MiB", count, run>>20, grew>>20)
	}
	entry, _, ok := g.Lookup(string(names[count-1 : run]))
	if !ok || entry != pclnTextStart+(count-1)*16 {
		t.Errorf("Lookup of the last function's long name = %#x %v", entry, ok)
	}
}

func TestMalformedPCLNTablesAreRefusedWhole(t *testing.T) {
	l := pclnLayouts[0]
	valid := func() []byte { return namedPCLN(l, sampleFuncs, 0x401400) }
	header := 8 + 8*l.ptrSize
	record := func(data []byte, i int) int {
		return int(l.order.Uint32(data[header+(2*i+1)*4:])) + header
	}
	cases := map[string]func([]byte) []byte{
		"not a pclntab": func(d []byte) []byte { return d[:12] },
		"header without its words": func(d []byte) []byte {
			return d[:16]
		},
		"record offset past the data": func(d []byte) []byte {
			l.order.PutUint32(d[header+3*4:], math.MaxUint32)
			return d
		},
		"too many functions": func(d []byte) []byte {
			l.order.PutUint64(d[8:], MaxGoFunctionCount+1)
			return d
		},
		"function table past the end": func(d []byte) []byte {
			l.order.PutUint64(d[8:], 1<<19)
			return d
		},
		"record past the end": func(d []byte) []byte {
			l.order.PutUint32(d[header+3*4:], safeconv.IntToUint32(len(d)))
			return d
		},
		"record overflowing the data": func(d []byte) []byte {
			l.order.PutUint32(d[header+3*4:], safeconv.IntToUint32(len(d)-header-4))
			return d
		},
		"name table past the end": func(d []byte) []byte {
			l.order.PutUint64(d[8+3*8:], uint64(len(d))+1)
			return d
		},
		"name past the name table": func(d []byte) []byte {
			l.order.PutUint32(d[record(d, 2)+4:], safeconv.IntToUint32(len(d)))
			return d
		},
		"unterminated name": func(d []byte) []byte {
			for i := len(d) - 16; i < len(d); i++ {
				d[i] = 'x'
			}
			l.order.PutUint32(d[record(d, 2)+4:], safeconv.IntToUint32(len(d)-safeconv.Uint64ToInt(l.order.Uint64(d[8+3*8:]))-8))
			return d
		},
		"funcdata past the end": func(d []byte) []byte {
			l.order.PutUint64(d[8+7*8:], uint64(len(d))+1)
			return d
		},
	}
	for name, corrupt := range cases {
		if _, err := ParseGoFunctions(corrupt(valid()), pclnTextStart); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	go120 := namedPCLN(l, nil, 0x401000)
	for _, cut := range []int{8 + 3*8, 8 + 7*8} {
		if _, err := ParseGoFunctions(go120[:cut], pclnTextStart); err == nil {
			t.Errorf("a Go 1.20 header cut at %d parsed", cut)
		}
	}
	go116 := namedPCLN(pclnLayouts[3], nil, 0x401000)
	for _, cut := range []int{8 + 2*8, 8 + 6*8} {
		if _, err := ParseGoFunctions(go116[:cut], pclnTextStart); err == nil {
			t.Errorf("a Go 1.16 header cut at %d parsed", cut)
		}
	}
}

func TestATableWithoutFunctionsHasNoNames(t *testing.T) {
	for _, l := range pclnLayouts {
		g, err := ParseGoFunctions(namedPCLN(l, nil, 0x401000), pclnTextStart)
		if err != nil {
			t.Fatalf("%s: %v", l.name, err)
		}
		if g.Len() != 0 || g.names != nil {
			t.Errorf("%s: %d functions, %d name bytes", l.name, g.Len(), len(g.names))
		}
		if _, _, ok := g.Lookup("main.main"); ok {
			t.Errorf("%s: an empty table resolved a name", l.name)
		}
	}
}

func TestFunctionNamesOverTheCapAreRefused(t *testing.T) {
	names := append(bytes.Repeat([]byte{'A'}, MaxGoFunctionNameBytes), 0)
	data := buildPCLN(pclnLayouts[0], []pclnFunc{{entry: pclnTextStart}}, pclnTextStart+16, names, []uint32{0})
	_, err := ParseGoFunctions(data, pclnTextStart)
	if err == nil || errors.Is(err, errMalformedPCLNTab) {
		t.Errorf("names of %d MiB: err = %v, want the size refusal", MaxGoFunctionNameBytes>>20, err)
	}
}

package probes

import (
	"debug/elf"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/gma1k/podtrace/internal/ebpf/safeelf"
	"github.com/gma1k/podtrace/internal/safeconv"
)

// maxGoPCLNTabSize bounds the .gopclntab read to build a function table. It
// is read whole while the table is built and dropped after; the largest real
// binaries measured carry about 44 MiB.
const maxGoPCLNTabSize = uint64(128) << 20

type goBinary struct {
	key        goBinaryKey
	identified bool
	funcs      *safeelf.GoFunctions
	held       uint64
	machine    elf.Machine
	progs      []elf.ProgHeader
	textAddr   uint64
	textOffset uint64
	textSize   uint64
}

func (b *goBinary) fileOffset(vaddr uint64) (uint64, bool) {
	for _, prog := range b.progs {
		if prog.Type == elf.PT_LOAD && vaddr >= prog.Vaddr && vaddr < prog.Vaddr+prog.Memsz {
			return vaddr - prog.Vaddr + prog.Off, true
		}
	}
	return 0, false
}

// readText reads the machine code in [start, end) from the .text section of
// the executable at path, which must be the one b was built from.
func (b *goBinary) readText(path string, start, end uint64) ([]byte, bool) {
	if start < b.textAddr || end > b.textAddr+b.textSize || end <= start {
		return nil, false
	}
	f, fi, err := safeelf.OpenRegular(path)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	if key, ok := goBinaryKeyOf(fi); b.identified && (!ok || key != b.key) {
		return nil, false
	}
	code := make([]byte, end-start)
	if _, err := f.ReadAt(code, safeconv.Uint64ToInt64(b.textOffset+(start-b.textAddr))); err != nil {
		return nil, false
	}
	return code, true
}

const goBinaryTTL = 30 * time.Second

// maxCachedGoBinaryBytes bounds what the cached function tables hold
// together.
const maxCachedGoBinaryBytes = uint64(96) << 20

// goBinaryKey names a parsed executable. Unlike a uprobe's fileID it keeps
// the device: a table reused for a different file would place probes at
// offsets that are not instruction boundaries there, while a miss only costs
// a re-parse.
type goBinaryKey struct {
	fileID
	dev uint64
}

func goBinaryKeyOf(fi os.FileInfo) (goBinaryKey, bool) {
	id, ok := fileIDOf(fi)
	if !ok {
		return goBinaryKey{}, false
	}
	return goBinaryKey{fileID: id, dev: uint64(fi.Sys().(*syscall.Stat_t).Dev)}, true // #nosec G115 -- a device number; only widened.
}

type cachedGoBinary struct {
	key      goBinaryKey
	bin      *goBinary
	lastUsed time.Time
}

func (b *goBinary) bytes() uint64 {
	if b == nil {
		return 0
	}
	return b.held
}

// goBinaryCache keeps the most recently parsed Go executables within
// maxCachedGoBinaryBytes, keyed by file identity, so a pass does not re-read
// the same pclntab per symbol.
type goBinaryCache struct {
	mu      sync.Mutex
	entries []*cachedGoBinary
	timer   *time.Timer
	now     func() time.Time
}

var goBinaries = &goBinaryCache{now: time.Now}

func (c *goBinaryCache) get(key goBinaryKey) (*goBinary, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.entries {
		if e.key == key {
			e.lastUsed = c.now()
			return e.bin, true
		}
	}
	return nil, false
}

func (c *goBinaryCache) put(key goBinaryKey, bin *goBinary) {
	c.mu.Lock()
	defer c.mu.Unlock()
	held := bin.bytes()
	for _, e := range c.entries {
		held += e.bin.bytes()
	}
	for len(c.entries) > 0 && held > maxCachedGoBinaryBytes {
		oldest := 0
		for i, e := range c.entries {
			if e.lastUsed.Before(c.entries[oldest].lastUsed) {
				oldest = i
			}
		}
		held -= c.entries[oldest].bin.bytes()
		c.entries = append(c.entries[:oldest], c.entries[oldest+1:]...)
	}
	c.entries = append(c.entries, &cachedGoBinary{key: key, bin: bin, lastUsed: c.now()})
	if c.timer == nil {
		c.timer = time.AfterFunc(goBinaryTTL, c.expire)
	}
}

// expire drops the tables unused for goBinaryTTL and re-arms itself while
// any remain.
func (c *goBinaryCache) expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	kept := c.entries[:0]
	for _, e := range c.entries {
		if now.Sub(e.lastUsed) < goBinaryTTL {
			kept = append(kept, e)
		}
	}
	for i := len(kept); i < len(c.entries); i++ {
		c.entries[i] = nil
	}
	c.entries = kept
	if len(c.entries) == 0 {
		c.timer = nil
		return
	}
	c.timer = time.AfterFunc(goBinaryTTL, c.expire)
}

func (c *goBinaryCache) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = nil
}

// loadGoBinary returns the parsed function table of the Go executable at
// path, reusing the one already parsed for the same file.
func loadGoBinary(path string) (*goBinary, bool) {
	defer recoverParse("loadGoBinary")
	f, fi, err := safeelf.OpenRegular(path)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	key, cacheable := goBinaryKeyOf(fi)
	if cacheable {
		if bin, ok := goBinaries.get(key); ok {
			return bin, true
		}
	}
	bin, ok := parseGoBinary(safeelf.PinnedPath(f, path))
	if !ok {
		return nil, false
	}
	bin.key, bin.identified = key, cacheable
	if cacheable {
		goBinaries.put(key, bin)
	}
	return bin, true
}

// parseGoBinary reads the function table from .gopclntab alone. Go 1.2 and
// later keep every function there, and .gosymtab has been empty since Go 1.3,
// so it is not read. The table keeps each function's entry and name offset
// and the names, not the section.
func parseGoBinary(path string) (*goBinary, bool) {
	f, err := openELFCapped(path)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()

	pcln := f.Section(".gopclntab")
	text := f.Section(".text")
	if pcln == nil || text == nil || pcln.Size > maxGoPCLNTabSize || text.Type == elf.SHT_NOBITS {
		return nil, false
	}
	pclnData, err := sectionDataCapped(pcln)
	if err != nil {
		return nil, false
	}
	textStart, ok := safeelf.GoTextStart(f.File)
	if !ok {
		return nil, false
	}
	funcs, err := safeelf.ParseGoFunctions(pclnData, textStart)
	if err != nil {
		return nil, false
	}
	progs := make([]elf.ProgHeader, 0, len(f.Progs))
	for _, prog := range f.Progs {
		progs = append(progs, prog.ProgHeader)
	}
	return &goBinary{
		funcs:      funcs,
		held:       funcs.Bytes(),
		machine:    f.Machine,
		progs:      progs,
		textAddr:   text.Addr,
		textOffset: text.Offset,
		textSize:   text.Size,
	}, true
}

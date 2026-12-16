package stacktrace

import (
	"context"
	"debug/elf"
	"fmt"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/ebpf/cache"
	"github.com/gma1k/podtrace/internal/ebpf/safeelf"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/hostfs"
	"github.com/gma1k/podtrace/internal/proccgroup"
	"github.com/gma1k/podtrace/internal/procfs"
	"github.com/gma1k/podtrace/internal/procmaps"
	"github.com/gma1k/podtrace/internal/safeconv"
	"github.com/gma1k/podtrace/internal/sanitize"
)

type Diagnostician interface {
	GetEvents() []*events.Event
}

type stackSummary struct {
	Key            string
	Count          int
	TotalLatencyNS uint64
	Sample         *events.Event
	FirstFrame     string
}

// avgLatencyMs is the mean latency of every event grouped under the stack.
func (s *stackSummary) avgLatencyMs() float64 {
	if s.Count == 0 {
		return 0
	}
	return float64(s.TotalLatencyNS) / float64(s.Count) / float64(config.NSPerMS)
}

type Resolver struct {
	inner stackResolver
}

// NewResolver returns a Resolver with an empty cache. It is not safe for
// concurrent use; construct one per report.
func NewResolver() *Resolver {
	return &Resolver{inner: stackResolver{cache: make(map[string]string)}}
}

// MaxFrameNameBytes bounds one rendered frame. Symbol names come from the
// traced binary, whose symbol table can hold a name of any length.
const MaxFrameNameBytes = 4 << 10

// Origin is the process a stack was captured in, as its event saw it.
type Origin struct {
	PID      uint32
	CgroupID uint64
	AtNS     uint64
}

// OriginOf is the process e's stack was captured in.
func OriginOf(e *events.Event) Origin {
	return Origin{PID: e.PID, CgroupID: e.CgroupID, AtNS: e.Timestamp}
}

// ResolveFrame renders one instruction pointer captured in origin's address
// space. Symbolising reads /proc/<pid> now, long after the capture, so when
// the process now holding the pid is in another cgroup, or started after the
// capture, the pid was reused and the frame is left as its raw address
// rather than named from another process's binary.
func (r *Resolver) ResolveFrame(ctx context.Context, origin Origin, addr uint64) string {
	name := sanitize.Truncate(r.inner.resolveFrom(ctx, origin, addr), MaxFrameNameBytes)
	return sanitize.Truncate(sanitize.Terminal(name), MaxFrameNameBytes)
}

type stackResolver struct {
	// symbols is nil in production, meaning sharedSymbolTables.
	symbols  *symbolTableCache
	cache    map[string]string
	segments map[string][]loadSegment
	mappings map[string][]exeMapping
	allMaps  map[string][]namedRange

	addr2lineRuns  int
	addr2lineFiles map[fileID]addr2lineRecord

	processes map[uint32]processIdentity
}

// processIdentity is what /proc says about the process now holding a pid.
type processIdentity struct {
	cgroupID uint64
	cgroupOK bool
	startNS  uint64
	startOK  bool
}

// Seams over /proc, replaceable so tests need no real processes.
var (
	processCgroupID = proccgroup.ID
	processStartNS  = func(pid uint32) (uint64, bool) {
		ticks, ok := procfs.StartTicks(pid)
		if !ok {
			return 0, false
		}
		return ticksToNS(ticks, cache.ClockTicks()), true
	}
)

// ticksToNS converts clock ticks to nanoseconds without overflowing.
func ticksToNS(ticks, hz uint64) uint64 {
	if hz == 0 {
		return 0
	}
	return ticks/hz*1e9 + ticks%hz*1e9/hz
}

// identity looks up the process now holding pid, once per report.
func (r *stackResolver) identity(pid uint32) processIdentity {
	if id, ok := r.processes[pid]; ok {
		return id
	}
	var id processIdentity
	id.cgroupID, id.cgroupOK = processCgroupID(pid)
	id.startNS, id.startOK = processStartNS(pid)
	if r.processes == nil {
		r.processes = make(map[uint32]processIdentity)
	}
	r.processes[pid] = id
	return id
}

// sameProcess reports whether the process now holding origin's pid may be
// the one that captured the stack: in the same cgroup, and started no later
// than the capture.
func (r *stackResolver) sameProcess(origin Origin) bool {
	if origin.CgroupID == 0 && origin.AtNS == 0 {
		return true
	}
	id := r.identity(origin.PID)
	if origin.CgroupID != 0 && id.cgroupOK && id.cgroupID != origin.CgroupID {
		return false
	}
	if origin.AtNS != 0 && id.startOK && id.startNS > origin.AtNS {
		return false
	}
	return true
}

// resolveFrom is resolve for a frame of origin, refusing to name it from a
// process that reused the pid.
func (r *stackResolver) resolveFrom(ctx context.Context, origin Origin, addr uint64) string {
	if addr != 0 && !IsKernelAddress(addr) && !r.sameProcess(origin) {
		return fmt.Sprintf("0x%x", addr)
	}
	return r.resolve(ctx, origin.PID, addr)
}

// IsKernelAddress reports whether addr is in the x86_64 and arm64 kernel
// half of the address space, above 0xffff800000000000.
func IsKernelAddress(addr uint64) bool {
	return addr >= 0xffff800000000000
}

// Bounds on addr2line, which runs once per address the in-process tables
// cannot name.
const (
	maxAddr2lineRunsPerReport = 64
	maxAddr2lineMissesPerFile = 4
)

// addr2lineRecord is what addr2line made of one executable so far.
type addr2lineRecord struct {
	resolved int
	missed   int
}

// addr2lineAllowed reports whether addr2line may be run on the executable
// identified by id: the report has runs left, and the file has either
// answered before or not yet failed maxAddr2lineMissesPerFile times.
func (r *stackResolver) addr2lineAllowed(id fileID, known bool) bool {
	if r.addr2lineRuns >= maxAddr2lineRunsPerReport {
		return false
	}
	if !known {
		return true
	}
	rec := r.addr2lineFiles[id]
	return rec.resolved > 0 || rec.missed < maxAddr2lineMissesPerFile
}

// recordAddr2line counts one run and whether it named the address.
func (r *stackResolver) recordAddr2line(id fileID, known, resolved bool) {
	r.addr2lineRuns++
	if !known {
		return
	}
	if r.addr2lineFiles == nil {
		r.addr2lineFiles = make(map[fileID]addr2lineRecord)
	}
	rec := r.addr2lineFiles[id]
	if resolved {
		rec.resolved++
	} else {
		rec.missed++
	}
	r.addr2lineFiles[id] = rec
}

// namedRange is one maps line reduced to what otherMappedFile reports: its
// address range, the file offset it maps from, and the base name of a file
// other than the executable, "" for the executable itself or an anonymous
// mapping.
type namedRange struct {
	start uint64
	end   uint64
	pgoff uint64
	name  string
}

// loadSegment is a PT_LOAD program header: the file-offset range it covers and
// the virtual address it loads at in the ELF's own (unbiased) address space.
type loadSegment struct {
	off    uint64
	vaddr  uint64
	filesz uint64
}

// exeMapping is one file-backed line from /proc/<pid>/maps: the runtime address
// range and the file offset at its start.
type exeMapping struct {
	start uint64
	end   uint64
	pgoff uint64
}

// resolve names addr, a frame of a user stack: every stack is captured with
// BPF_F_USER_STACK, so a kernel-range value in one was not a return address
// but a word the process left in its frame chain, and is marked invalid
// rather than looked up in the kernel's symbols.
func (r *stackResolver) resolve(ctx context.Context, pid uint32, addr uint64) string {
	select {
	case <-ctx.Done():
		return ""
	default:
	}

	if addr == 0 {
		return ""
	}
	if r.cache == nil {
		r.cache = make(map[string]string)
	}
	if IsKernelAddress(addr) {
		return fmt.Sprintf("[invalid user frame 0x%x]", addr)
	}
	mapsPath, err := procfs.Readlink(fmt.Sprintf("%d/exe", pid))
	if err != nil || mapsPath == "" {
		return fmt.Sprintf("0x%x", addr)
	}
	exePath := exeLink(pid)
	if !hostfs.IsRegularFile(exePath) {
		return fmt.Sprintf("0x%x", addr)
	}
	key := exePath + "|" + fmt.Sprintf("%x", addr)
	if v, ok := r.cache[key]; ok {
		return v
	}
	symAddrForTable := addr
	v, translated := r.translateAddr(pid, mapsPath, exePath, addr)
	if translated {
		symAddrForTable = v
	} else if other, unmapped := r.otherMappedFile(pid, mapsPath, addr); other.name != "" || unmapped {
		v := fmt.Sprintf("0x%x", addr)
		if other.name != "" {
			v = r.nameInMappedFile(pid, other, addr)
		}
		r.cache[key] = v
		return v
	}
	if name := r.symbolTables().get(exePath).lookupAt(exePath, symAddrForTable); name != "" {
		r.cache[key] = name
		return name
	}

	unresolved := fmt.Sprintf("%s@0x%x", filepath.Base(mapsPath), addr)
	if translated {
		unresolved = fileRelativeFrame(filepath.Base(mapsPath), symAddrForTable)
	}
	id, known := statFileID(exePath)
	if !r.addr2lineAllowed(id, known) {
		r.cache[key] = unresolved
		return unresolved
	}
	addr2lineBin, err := exec.LookPath("addr2line")
	if err != nil {
		r.cache[key] = unresolved
		return unresolved
	}
	timeoutCtx, cancel := context.WithTimeout(ctx, config.DefaultAddr2lineTimeout)
	defer cancel()
	cmd := exec.CommandContext(timeoutCtx, addr2lineBin, "-e", exePath, fmt.Sprintf("%#x", symAddrForTable)) // #nosec G204 -- LookPath-resolved binary; exePath is the fixed /proc/<pid>/exe link; address is %#x-formatted
	out, err := cmd.Output()
	line := strings.TrimSpace(string(out))
	if err != nil || line == "" || line == "??:0" || line == "??:?" {
		r.recordAddr2line(id, known, false)
		r.cache[key] = unresolved
		return unresolved
	}
	r.recordAddr2line(id, known, true)
	line = filepath.Base(mapsPath) + ":" + line
	r.cache[key] = line
	return line
}

func (r *stackResolver) symbolTables() *symbolTableCache {
	if r.symbols != nil {
		return r.symbols
	}
	return sharedSymbolTables
}

// exeLink is the kernel's link to the file pid is executing.
func exeLink(pid uint32) string {
	return filepath.Join(config.ProcBasePath, strconv.FormatUint(uint64(pid), 10), "exe")
}

// translateAddr converts a runtime instruction pointer into the ELF virtual
// address addr2line expects.
func (r *stackResolver) translateAddr(pid uint32, mapsPath, filePath string, addr uint64) (uint64, bool) {
	mappings := r.exeMappings(pid, mapsPath)
	var fileOffset uint64
	found := false
	for _, m := range mappings {
		if addr >= m.start && addr < m.end {
			fileOffset = addr - m.start + m.pgoff
			found = true
			break
		}
	}
	if !found {
		return 0, false
	}

	for _, s := range r.loadSegments(filePath) {
		if fileOffset >= s.off && fileOffset < s.off+s.filesz {
			return fileOffset - s.off + s.vaddr, true
		}
	}
	return 0, false
}

// exeMappings returns the file-backed mappings of exePath in process pid,
// parsed from /proc/<pid>/maps and cached per (pid, exePath).
func (r *stackResolver) exeMappings(pid uint32, exePath string) []exeMapping {
	if r.mappings == nil {
		r.mappings = make(map[string][]exeMapping)
	}
	key := fmt.Sprintf("%d|%s", pid, exePath)
	if m, ok := r.mappings[key]; ok {
		return m
	}

	want := strings.TrimSuffix(exePath, deletedSuffix)
	var out []exeMapping
	if err := procmaps.ScanProcess(pid, func(e procmaps.Entry) bool {
		if e.Path == want {
			out = append(out, exeMapping{start: e.Start, end: e.End, pgoff: e.Offset})
		}
		return true
	}); err != nil {
		out = nil
	}
	r.mappings[key] = out
	return out
}

const deletedSuffix = " (deleted)"

// otherMappedFile finds the mapping of a file other than the executable at
// addr in pid, such as libc.so.6 or [vdso]; one with no name when addr is in
// the executable, in an anonymous mapping, or the maps cannot be read.
func (r *stackResolver) otherMappedFile(pid uint32, exePath string, addr uint64) (mapped namedRange, unmapped bool) {
	if r.allMaps == nil {
		r.allMaps = make(map[string][]namedRange)
	}
	key := fmt.Sprintf("%d|%s", pid, exePath)
	ranges, ok := r.allMaps[key]
	if !ok {
		ranges = mappedRanges(pid, strings.TrimSuffix(exePath, deletedSuffix))
		r.allMaps[key] = ranges
	}
	for _, m := range ranges {
		if addr >= m.start && addr < m.end {
			return m, false
		}
	}
	return namedRange{}, len(ranges) > 0
}

// nameInMappedFile names addr inside a file other than the executable: its
// function from the file's own symbols, read through the process's map_files
// link to the inode it maps, or else the file and the address within it.
func (r *stackResolver) nameInMappedFile(pid uint32, m namedRange, addr uint64) string {
	if strings.HasPrefix(m.name, "[") {
		return fileRelativeFrame(m.name, addr-m.start)
	}
	opener := filepath.Join(config.ProcBasePath, strconv.FormatUint(uint64(pid), 10), "map_files",
		fmt.Sprintf("%x-%x", m.start, m.end))
	vaddr := fileOffsetToVaddr(r.loadSegments(opener), addr-m.start+m.pgoff)
	if name := r.symbolTables().get(opener).lookupAt(opener, vaddr); name != "" {
		return name
	}
	return fileRelativeFrame(m.name, vaddr)
}

// mappedRanges reads pid's maps keeping only base names, interned, so the
// cache holds at most one copy of each name however many lines repeat it.
func mappedRanges(pid uint32, exe string) []namedRange {
	var ranges []namedRange
	names := make(map[string]string)
	if err := procmaps.ScanProcess(pid, func(e procmaps.Entry) bool {
		m := namedRange{start: e.Start, end: e.End, pgoff: e.Offset}
		if e.Path != "" && e.Path != exe {
			base := filepath.Base(e.Path)
			if interned, seen := names[base]; seen {
				base = interned
			} else {
				base = strings.Clone(base)
				names[base] = base
			}
			m.name = base
		}
		ranges = append(ranges, m)
		return true
	}); err != nil {
		return nil
	}
	return ranges
}

// loadSegments returns exePath's PT_LOAD program headers, parsing the ELF once
// and caching the result.
func (r *stackResolver) loadSegments(exePath string) []loadSegment {
	if r.segments == nil {
		r.segments = make(map[string][]loadSegment)
	}
	if s, ok := r.segments[exePath]; ok {
		return s
	}

	out := readLoadSegments(exePath)
	r.segments[exePath] = out
	return out
}

func readLoadSegments(exePath string) (out []loadSegment) {
	defer safeelf.RecoverParse("stacktrace.loadSegments")
	f, _, err := safeelf.OpenRegular(exePath)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	ef, err := safeelf.NewFile(f)
	if err != nil {
		return nil
	}
	return loadSegmentsOf(ef)
}

// loadSegmentsOf returns an ELF's PT_LOAD program headers.
func loadSegmentsOf(ef *elf.File) []loadSegment {
	var out []loadSegment
	for _, p := range ef.Progs {
		if p.Type == elf.PT_LOAD {
			out = append(out, loadSegment{off: p.Off, vaddr: p.Vaddr, filesz: p.Filesz})
		}
	}
	return out
}

func GenerateStackTraceSectionWithContext(d Diagnostician, ctx context.Context) string {
	allEvents := d.GetEvents()
	if len(allEvents) == 0 {
		return ""
	}

	resolver := NewResolver()
	stackMap := make(map[string]*stackSummary)
	processed := 0

	for _, e := range allEvents {
		if processed >= config.MaxEventsForStacks {
			break
		}
		if e == nil {
			continue
		}
		if len(e.Stack) == 0 {
			continue
		}
		if e.LatencyNS < safeconv.Int64ToUint64(config.MinLatencyForStackNS) && e.Type != events.EventLockContention && e.Type != events.EventDBQuery {
			continue
		}
		processed++
		top := e.Stack[0]
		frame := resolver.ResolveFrame(ctx, OriginOf(e), top)
		if frame == "" {
			continue
		}
		key := fmt.Sprintf("%s|%d", frame, e.Type)
		if entry, ok := stackMap[key]; ok {
			entry.Count++
			entry.TotalLatencyNS += e.LatencyNS
		} else {
			stackMap[key] = &stackSummary{
				Key:            key,
				Count:          1,
				TotalLatencyNS: e.LatencyNS,
				Sample:         e,
				FirstFrame:     frame,
			}
		}
	}

	if len(stackMap) == 0 {
		return ""
	}

	var summaries []*stackSummary
	for _, v := range stackMap {
		summaries = append(summaries, v)
	}
	sort.Slice(summaries, func(i, j int) bool {
		if summaries[i].Count != summaries[j].Count {
			return summaries[i].Count > summaries[j].Count
		}
		if summaries[i].TotalLatencyNS != summaries[j].TotalLatencyNS {
			return summaries[i].TotalLatencyNS > summaries[j].TotalLatencyNS
		}
		return summaries[i].Key < summaries[j].Key
	})

	var report strings.Builder
	report.WriteString("Stack Traces for Slow Operations:\n")
	limit := config.MaxStackTracesLimit
	if len(summaries) < limit {
		limit = len(summaries)
	}
	for i := 0; i < limit; i++ {
		s := summaries[i]
		e := s.Sample
		if e.Target != "" {
			fmt.Fprintf(&report, "  Hot stack %d: %d events, type=%s, target=%s, avg latency=%.2fms\n", i+1, s.Count, e.TypeString(), sanitize.Terminal(e.Target), s.avgLatencyMs())
		} else {
			fmt.Fprintf(&report, "  Hot stack %d: %d events, type=%s, avg latency=%.2fms\n", i+1, s.Count, e.TypeString(), s.avgLatencyMs())
		}
		maxFrames := config.MaxStackFramesLimit
		if len(e.Stack) < maxFrames {
			maxFrames = len(e.Stack)
		}
		for j := 0; j < maxFrames; j++ {
			frame := resolver.ResolveFrame(ctx, OriginOf(e), e.Stack[j])
			if frame == "" {
				break
			}
			fmt.Fprintf(&report, "    #%d %s\n", j, frame)
		}
	}
	report.WriteString("\n")
	return report.String()
}

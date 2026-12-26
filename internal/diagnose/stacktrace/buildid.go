package stacktrace

import (
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/ebpf/safeelf"
	"github.com/gma1k/podtrace/internal/proccgroup"
	"github.com/gma1k/podtrace/internal/procfs"
	"github.com/gma1k/podtrace/internal/procmaps"
	"github.com/gma1k/podtrace/internal/sanitize"
)

// BuildIDSize is the length of a build ID as the kernel records it in a
// stack: longer IDs are cut and shorter ones zero-padded.
const BuildIDSize = 20

// BuildID identifies one build of an ELF file.
type BuildID [BuildIDSize]byte

// short is enough of the ID to tell builds apart in a frame name.
func (id BuildID) short() string { return hex.EncodeToString(id[:4]) }

// Bounds of a BuildIDIndex, over every scope together. A scope that fills one
// displaces its own least recently used entries.
const (
	maxIndexedFiles        = 8192
	maxIndexedFileBytes    = 32 << 20
	maxIdentifiedFiles     = 16384
	maxOpenersPerFile      = 4
	maxSegmentsPerFile     = 1024
	maxMappingsPerLearn    = 512
	maxFilesOpenedPerLearn = 32
	maxNamedFrames         = 1 << 17
	maxNamedFrameBytes     = 24 << 20
	maxFileNameBytes       = 256
	maxScannedCgroups      = 4096
	maxCgroupScanPIDs      = 16
	maxProcEntriesScanned  = 1 << 15
	cgroupScanInterval     = 30 * time.Second
	namedFrameOverhead     = 144
	indexedFileOverhead    = 1024
	loadSegmentBytes       = 24
)

// BuildIDIndex names frames the kernel captured as a build ID and an offset
// into the file, which stay meaningful after the process that ran them is
// gone.
type BuildIDIndex struct {
	mu sync.Mutex

	files *fairCache[BuildID, *indexedFile]

	identified *fairCache[fileID, BuildID]

	names *fairCache[locatedFrame, string]

	scanned map[uint64]time.Time

	now        func() time.Time
	cgroupPIDs func(cgroups map[uint64]string) map[uint64][]uint32
}

// NewBuildIDIndex returns an empty index.
func NewBuildIDIndex() *BuildIDIndex {
	return &BuildIDIndex{
		files:      newFairCache[BuildID, *indexedFile](maxIndexedFiles, maxIndexedFileBytes),
		identified: newFairCache[fileID, BuildID](maxIdentifiedFiles, 0),
		names:      newFairCache[locatedFrame, string](maxNamedFrames, maxNamedFrameBytes),
		scanned:    map[uint64]time.Time{},
		now:        time.Now,
		cgroupPIDs: processesInCgroups,
	}
}

// indexedFile is what a scope knows of the files carrying one build ID.
type indexedFile struct {
	name     string
	segments []loadSegment
	openers  []fileOpener
}

// fileOpener is a way to reach a file, and the file it reached when it was
// learned: a path under /proc/<pid> may lead elsewhere once the pid is
// reused.
type fileOpener struct {
	path string
	id   fileID
}

func (f *indexedFile) addOpener(opener fileOpener) {
	f.openers = slices.DeleteFunc(f.openers, func(o fileOpener) bool { return o.path == opener.path })
	f.openers = slices.Insert(f.openers, 0, opener)
	if len(f.openers) > maxOpenersPerFile {
		f.openers = f.openers[:maxOpenersPerFile]
	}
}

// rename names the file by base, when base sorts before its current name.
func (f *indexedFile) rename(base string) {
	if base != "" && base < f.name {
		f.name = base
	}
}

// bytes estimates what the file costs on the heap.
func (f *indexedFile) bytes() int64 {
	return indexedFileOverhead + loadSegmentBytes*int64(len(f.segments))
}

// fileBaseName is the name a file is shown by, from the path it is mapped at.
func fileBaseName(path string) string {
	return sanitize.Truncate(sanitize.Terminal(filepath.Base(path)), maxFileNameBytes)
}

// locatedFrame is one instruction named by its file's build ID.
type locatedFrame struct {
	id     BuildID
	offset uint64
}

// Known reports whether scope has mapped a file carrying id.
func (x *BuildIDIndex) Known(scope string, id BuildID) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	_, ok := x.files.get(scope, id)
	return ok
}

// mapping is one executable file mapping of a process.
type mapping struct {
	path   string
	opener string
}

// learnedFile is one file a process had mapped: its identity, the build ID it
// carries, and, when it was read just now, what was read from it, nil for a
// file with no build ID.
type learnedFile struct {
	opener  fileOpener
	name    string
	buildID BuildID
	read    bool
	file    *indexedFile
}

// inCgroup reports whether pid may still be the process sampled in cgroupID.
func inCgroup(pid uint32, cgroupID uint64) bool {
	if cgroupID == 0 {
		return true
	}
	id, ok := processCgroupID(pid)
	return !ok || id == cgroupID
}

// Learn indexes for scope the files pid, a process of cgroupID, has mapped
// executable.
func (x *BuildIDIndex) Learn(scope string, cgroupID uint64, pid uint32) {
	if !inCgroup(pid, cgroupID) {
		return
	}
	learned := x.readMappedFiles(scope, pid)
	if len(learned) == 0 || !inCgroup(pid, cgroupID) {
		return
	}

	x.mu.Lock()
	defer x.mu.Unlock()
	for _, l := range learned {
		if l.read {
			x.identified.put(scope, l.opener.id, l.buildID, 1)
		}
		if l.buildID == (BuildID{}) {
			continue
		}
		if known, ok := x.files.get(scope, l.buildID); ok {
			known.addOpener(l.opener)
			known.rename(l.name)
			continue
		}
		if l.file != nil {
			x.files.put(scope, l.buildID, l.file, l.file.bytes())
		}
	}
}

// readMappedFiles identifies the files pid has mapped executable, reading at
// most maxFilesOpenedPerLearn of those scope has not seen.
func (x *BuildIDIndex) readMappedFiles(scope string, pid uint32) []learnedFile {
	pidDir := strconv.FormatUint(uint64(pid), 10)
	var todo []mapping
	_ = procmaps.ScanProcess(pid, func(e procmaps.Entry) bool {
		if !e.Executable() || e.Inode == 0 || !strings.HasPrefix(e.Path, "/") {
			return true
		}
		todo = append(todo, mapping{
			path:   e.Path,
			opener: filepath.Join(config.ProcBasePath, pidDir, "map_files", fmt.Sprintf("%x-%x", e.Start, e.End)),
		})
		return len(todo) < maxMappingsPerLearn
	})

	var learned []learnedFile
	opened := 0
	seen := make(map[fileID]struct{}, len(todo))
	for _, m := range todo {
		id, ok := statFileID(m.opener)
		if !ok {
			continue
		}
		if _, again := seen[id]; again {
			continue
		}
		l := learnedFile{opener: fileOpener{path: m.opener, id: id}, name: fileBaseName(m.path)}
		if l.buildID, ok = x.identify(scope, id); !ok {
			if opened >= maxFilesOpenedPerLearn {
				continue
			}
			opened++
			l.read = true
			if f, buildID, ok := readIndexedFile(m.opener, m.path); ok {
				l.file, l.buildID, l.opener = f, buildID, f.openers[0]
			}
		}
		seen[id] = struct{}{}
		learned = append(learned, l)
	}
	return learned
}

// identify returns the build ID scope read from the file id, false when the
// file must be read: it never was, or what was read of it is forgotten.
func (x *BuildIDIndex) identify(scope string, id fileID) (BuildID, bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	buildID, ok := x.identified.get(scope, id)
	if !ok || buildID == (BuildID{}) {
		return buildID, ok
	}
	_, ok = x.files.get(scope, buildID)
	return buildID, ok
}

// LearnCgroups indexes the files mapped by a few live processes of each
// cgroup, for frames whose own process exited before it could be read.
func (x *BuildIDIndex) LearnCgroups(cgroups map[uint64]string) {
	x.mu.Lock()
	now := x.now()
	due := make(map[uint64]string, len(cgroups))
	for cgroupID, scope := range cgroups {
		if last, ok := x.scanned[cgroupID]; ok && now.Sub(last) < cgroupScanInterval {
			continue
		}
		if len(x.scanned) >= maxScannedCgroups {
			x.scanned = map[uint64]time.Time{}
		}
		x.scanned[cgroupID] = now
		due[cgroupID] = scope
	}
	x.mu.Unlock()
	if len(due) == 0 {
		return
	}

	for cgroupID, pids := range x.cgroupPIDs(due) {
		for _, pid := range pids {
			x.Learn(due[cgroupID], cgroupID, pid)
		}
	}
}

// Name names the instruction at offset in the file carrying id that scope
// mapped: its function when the file's symbols cover it, and otherwise the
// file's base name and the address within it.
func (x *BuildIDIndex) Name(scope string, id BuildID, offset uint64) string {
	x.mu.Lock()
	if n, ok := x.describeLocked(scope, id, offset); ok {
		x.mu.Unlock()
		return n
	}
	known, ok := x.files.get(scope, id)
	var f indexedFile
	if ok {
		f = *known
		f.openers = slices.Clone(known.openers)
	}
	x.mu.Unlock()
	if !ok {
		return unknownBuildIDFrame(id, offset)
	}

	vaddr := fileOffsetToVaddr(f.segments, offset)
	for _, opener := range f.openers {
		if current, ok := statFileID(opener.path); !ok || current != opener.id {
			continue
		}
		name := sharedSymbolTables.get(opener.path).lookupAt(opener.path, vaddr)
		if name != "" {
			name = sanitize.Truncate(sanitize.Terminal(name), MaxFrameNameBytes)
		}
		x.mu.Lock()
		x.rememberNameLocked(scope, locatedFrame{id: id, offset: offset}, name)
		x.mu.Unlock()
		if name == "" {
			return fileRelativeFrame(f.name, vaddr)
		}
		return name
	}
	return fileRelativeFrame(f.name, vaddr)
}

// Describe is Name without reading any file: the function when a name was
// found before, otherwise the file and address.
func (x *BuildIDIndex) Describe(scope string, id BuildID, offset uint64) string {
	x.mu.Lock()
	defer x.mu.Unlock()
	if n, ok := x.describeLocked(scope, id, offset); ok {
		return n
	}
	if f, ok := x.files.get(scope, id); ok {
		return fileRelativeFrame(f.name, fileOffsetToVaddr(f.segments, offset))
	}
	return unknownBuildIDFrame(id, offset)
}

// describeLocked renders a frame whose symbols were read before: its function,
// or when they had none for it, the file under its current name.
func (x *BuildIDIndex) describeLocked(scope string, id BuildID, offset uint64) (string, bool) {
	n, ok := x.names.get(scope, locatedFrame{id: id, offset: offset})
	if !ok || n != "" {
		return n, ok
	}
	if f, ok := x.files.get(scope, id); ok {
		return fileRelativeFrame(f.name, fileOffsetToVaddr(f.segments, offset)), true
	}
	return "", false
}

func (x *BuildIDIndex) rememberNameLocked(scope string, key locatedFrame, name string) {
	x.names.put(scope, key, name, int64(len(name)+namedFrameOverhead))
}

// fileRelativeFrame names an address within a file whose symbols do not
// cover it.
func fileRelativeFrame(name string, vaddr uint64) string {
	return fmt.Sprintf("%s+0x%x", name, vaddr)
}

// unknownBuildIDFrame names a frame in a file the index never saw mapped by
// a live process.
func unknownBuildIDFrame(id BuildID, offset uint64) string {
	return fmt.Sprintf("[build-id %s]+0x%x", id.short(), offset)
}

// fileOffsetToVaddr converts an offset into a file to the address it loads
// at in the file's own ELF image.
func fileOffsetToVaddr(segments []loadSegment, offset uint64) uint64 {
	for _, s := range segments {
		if offset >= s.off && offset < s.off+s.filesz {
			return offset - s.off + s.vaddr
		}
	}
	return offset
}

// readIndexedFile reads the build ID and load segments of the file opener
// reaches, mapped at path.
func readIndexedFile(opener, path string) (f *indexedFile, id BuildID, ok bool) {
	defer safeelf.RecoverParse("stacktrace.readIndexedFile")
	raw, info, err := safeelf.OpenRegular(opener)
	if err != nil {
		return nil, BuildID{}, false
	}
	defer func() { _ = raw.Close() }()
	ef, err := safeelf.NewFile(raw)
	if err != nil {
		return nil, BuildID{}, false
	}
	id, ok = elfBuildID(ef)
	if !ok {
		return nil, BuildID{}, false
	}
	fid, _ := fileIDFromInfo(info)
	segments := loadSegmentsOf(ef)
	return &indexedFile{
		name:     fileBaseName(path),
		segments: slices.Clone(segments[:min(len(segments), maxSegmentsPerFile)]),
		openers:  []fileOpener{{path: opener, id: fid}},
	}, id, true
}

// The GNU build ID note.
const (
	noteTypeGNUBuildID = 3
	noteNameGNU        = "GNU\x00"
)

// elfBuildID reads the GNU build ID from f's PT_NOTE segments, where the
// kernel reads it when it records a stack, padded or cut to BuildIDSize the
// way the kernel does.
func elfBuildID(f *elf.File) (BuildID, bool) {
	for _, p := range f.Progs {
		if p.Type != elf.PT_NOTE {
			continue
		}
		data := make([]byte, min(p.Filesz, safeelf.MaxNoteSize))
		n, _ := io.ReadFull(p.Open(), data)
		if id, ok := buildIDInNotes(data[:n], f.ByteOrder); ok {
			return id, true
		}
	}
	return BuildID{}, false
}

// buildIDInNotes finds the GNU build ID among a segment's notes.
func buildIDInNotes(data []byte, order binary.ByteOrder) (BuildID, bool) {
	for len(data) >= 12 {
		namesz := uint64(order.Uint32(data[0:4]))
		descsz := uint64(order.Uint32(data[4:8]))
		typ := order.Uint32(data[8:12])
		nameEnd := 12 + (namesz+3)&^3
		descEnd := nameEnd + (descsz+3)&^3
		if nameEnd > uint64(len(data)) || nameEnd+descsz > uint64(len(data)) {
			return BuildID{}, false
		}
		if typ == noteTypeGNUBuildID && namesz == uint64(len(noteNameGNU)) &&
			string(data[12:12+namesz]) == noteNameGNU && descsz > 0 {
			var id BuildID
			copy(id[:], data[nameEnd:nameEnd+descsz])
			return id, true
		}
		if descEnd >= uint64(len(data)) {
			break
		}
		data = data[descEnd:]
	}
	return BuildID{}, false
}

// processesInCgroups lists up to maxCgroupScanPIDs live processes of each
// cgroup, by pid, reading at most maxProcEntriesScanned /proc entries. /proc
// lists processes by pid, so those found are each cgroup's oldest, which are
// the ones that stay.
func processesInCgroups(cgroups map[uint64]string) map[uint64][]uint32 {
	dir, err := procfs.Open(".")
	if err != nil {
		return nil
	}
	defer func() { _ = dir.Close() }()
	out := make(map[uint64][]uint32, len(cgroups))
	scanned, full := 0, 0
	for scanned < maxProcEntriesScanned && full < len(cgroups) {
		names, err := dir.Readdirnames(1024)
		for _, name := range names {
			scanned++
			pid, perr := strconv.ParseUint(name, 10, 32)
			if perr != nil {
				continue
			}
			id, ok := proccgroup.ID(uint32(pid))
			if !ok {
				continue
			}
			if _, wanted := cgroups[id]; !wanted || len(out[id]) >= maxCgroupScanPIDs {
				continue
			}
			out[id] = append(out[id], uint32(pid))
			if len(out[id]) == maxCgroupScanPIDs {
				full++
			}
		}
		if err != nil || len(names) == 0 {
			break
		}
	}
	for _, pids := range out {
		slices.Sort(pids)
	}
	return out
}

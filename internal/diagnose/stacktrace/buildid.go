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

// Bounds of a BuildIDIndex. Each map is kept in two generations: when the
// current one fills, it becomes the previous one and the old previous one is
// dropped, so what is still in use survives by being promoted on use.
const (
	maxIndexedFiles        = 4096
	maxIndexedInodes       = 16384
	maxOpenersPerFile      = 4
	maxMappingsPerLearn    = 512
	maxFilesOpenedPerLearn = 32
	maxNamedFrames         = 1 << 16
	maxNamedFrameBytes     = 8 << 20
	maxFileNameBytes       = 256
	maxScannedCgroups      = 4096
	maxCgroupScanPIDs      = 16
	maxProcEntriesScanned  = 1 << 15
	cgroupScanInterval     = 30 * time.Second
	namedFrameOverhead     = 64
)

// BuildIDIndex names frames the kernel captured as a build ID and an offset
// into the file, which stay meaningful after the process that ran them is
// gone.
type BuildIDIndex struct {
	mu sync.Mutex

	files    map[BuildID]*indexedFile
	oldFiles map[BuildID]*indexedFile

	inodes map[mappedInode]BuildID

	names     map[locatedFrame]string
	oldNames  map[locatedFrame]string
	nameBytes int

	scanned map[uint64]time.Time

	now        func() time.Time
	cgroupPIDs func(cgroupID uint64) []uint32
}

// NewBuildIDIndex returns an empty index.
func NewBuildIDIndex() *BuildIDIndex {
	return &BuildIDIndex{
		files:      map[BuildID]*indexedFile{},
		oldFiles:   map[BuildID]*indexedFile{},
		inodes:     map[mappedInode]BuildID{},
		names:      map[locatedFrame]string{},
		oldNames:   map[locatedFrame]string{},
		scanned:    map[uint64]time.Time{},
		now:        time.Now,
		cgroupPIDs: processesInCgroup,
	}
}

// mappedInode is a file as /proc/<pid>/maps names it.
type mappedInode struct {
	device string
	inode  uint64
}

// indexedFile is what the index knows of one file carrying a build ID.
type indexedFile struct {
	id       fileID
	name     string
	segments []loadSegment
	openers  []string
}

func (f *indexedFile) addOpener(path string) {
	for i, o := range f.openers {
		if o == path {
			copy(f.openers[1:i+1], f.openers[:i])
			f.openers[0] = path
			return
		}
	}
	f.openers = append([]string{path}, f.openers...)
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

// fileBaseName is the name a file is shown by, from the path it is mapped at.
func fileBaseName(path string) string {
	return sanitize.Truncate(sanitize.Terminal(filepath.Base(path)), maxFileNameBytes)
}

// locatedFrame is one instruction named by its file's build ID.
type locatedFrame struct {
	id     BuildID
	offset uint64
}

// Known reports whether the index has learned the file carrying id.
func (x *BuildIDIndex) Known(id BuildID) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.fileLocked(id) != nil
}

func (x *BuildIDIndex) fileLocked(id BuildID) *indexedFile {
	if f, ok := x.files[id]; ok {
		return f
	}
	f, ok := x.oldFiles[id]
	if !ok {
		return nil
	}
	delete(x.oldFiles, id)
	x.addFileLocked(id, f)
	return f
}

func (x *BuildIDIndex) addFileLocked(id BuildID, f *indexedFile) {
	if len(x.files) >= maxIndexedFiles {
		x.oldFiles = x.files
		x.files = map[BuildID]*indexedFile{}
	}
	x.files[id] = f
}

func (x *BuildIDIndex) rememberInodeLocked(inode mappedInode, id BuildID) {
	if len(x.inodes) >= maxIndexedInodes {
		x.inodes = map[mappedInode]BuildID{}
	}
	x.inodes[inode] = id
}

// mapping is one executable file mapping of a process.
type mapping struct {
	inode  mappedInode
	path   string
	opener string
}

// Learn indexes the files pid has mapped executable.
func (x *BuildIDIndex) Learn(pid uint32) {
	pidDir := strconv.FormatUint(uint64(pid), 10)
	var todo []mapping
	_ = procmaps.ScanProcess(pid, func(e procmaps.Entry) bool {
		if !e.Executable() || e.Inode == 0 || !strings.HasPrefix(e.Path, "/") {
			return true
		}
		todo = append(todo, mapping{
			inode:  mappedInode{device: e.Device, inode: e.Inode},
			path:   e.Path,
			opener: filepath.Join(config.ProcBasePath, pidDir, "map_files", fmt.Sprintf("%x-%x", e.Start, e.End)),
		})
		return len(todo) < maxMappingsPerLearn
	})

	opened := 0
	for _, m := range todo {
		x.mu.Lock()
		id, seen := x.inodes[m.inode]
		if seen {
			if f := x.fileLocked(id); f != nil {
				f.addOpener(m.opener)
				f.rename(fileBaseName(m.path))
			}
			x.mu.Unlock()
			continue
		}
		x.mu.Unlock()
		if opened >= maxFilesOpenedPerLearn {
			continue
		}
		opened++
		f, id, ok := readIndexedFile(m.opener, m.path)
		x.mu.Lock()
		x.rememberInodeLocked(m.inode, id)
		if ok {
			if known := x.fileLocked(id); known != nil {
				known.addOpener(m.opener)
				known.rename(f.name)
			} else {
				x.addFileLocked(id, f)
			}
		}
		x.mu.Unlock()
	}
}

// LearnCgroup indexes the files mapped by a few live processes of a cgroup,
// for frames whose own process exited before it could be read.
func (x *BuildIDIndex) LearnCgroup(cgroupID uint64) {
	x.mu.Lock()
	now := x.now()
	if last, ok := x.scanned[cgroupID]; ok && now.Sub(last) < cgroupScanInterval {
		x.mu.Unlock()
		return
	}
	if len(x.scanned) >= maxScannedCgroups {
		x.scanned = map[uint64]time.Time{}
	}
	x.scanned[cgroupID] = now
	x.mu.Unlock()

	for _, pid := range x.cgroupPIDs(cgroupID) {
		x.Learn(pid)
	}
}

// Name names the instruction at offset in the file carrying id: its function
// when the file's symbols cover it, and otherwise the file's base name and
// the address within it. What the symbols say is remembered, a function or
// that there is none, so a frame keeps its name once its processes are gone.
func (x *BuildIDIndex) Name(id BuildID, offset uint64) string {
	key := locatedFrame{id: id, offset: offset}
	x.mu.Lock()
	if n, ok := x.describeLocked(id, offset); ok {
		x.mu.Unlock()
		return n
	}
	known := x.fileLocked(id)
	var f indexedFile
	if known != nil {
		f = *known
		f.openers = append([]string(nil), known.openers...)
	}
	x.mu.Unlock()
	if known == nil {
		return unknownBuildIDFrame(id, offset)
	}

	vaddr := fileOffsetToVaddr(f.segments, offset)
	for _, opener := range f.openers {
		if current, ok := statFileID(opener); !ok || current != f.id {
			continue
		}
		name := sharedSymbolTables.get(opener).lookupAt(opener, vaddr)
		if name != "" {
			name = sanitize.Truncate(sanitize.Terminal(name), MaxFrameNameBytes)
		}
		x.mu.Lock()
		x.rememberNameLocked(key, name)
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
func (x *BuildIDIndex) Describe(id BuildID, offset uint64) string {
	x.mu.Lock()
	defer x.mu.Unlock()
	if n, ok := x.describeLocked(id, offset); ok {
		return n
	}
	if f := x.fileLocked(id); f != nil {
		return fileRelativeFrame(f.name, fileOffsetToVaddr(f.segments, offset))
	}
	return unknownBuildIDFrame(id, offset)
}

// describeLocked renders a frame whose symbols were read before: its function,
// or when they had none for it, the file under its current name.
func (x *BuildIDIndex) describeLocked(id BuildID, offset uint64) (string, bool) {
	n, ok := x.nameLocked(locatedFrame{id: id, offset: offset})
	if !ok || n != "" {
		return n, ok
	}
	if f := x.fileLocked(id); f != nil {
		return fileRelativeFrame(f.name, fileOffsetToVaddr(f.segments, offset)), true
	}
	return "", false
}

func (x *BuildIDIndex) nameLocked(key locatedFrame) (string, bool) {
	if n, ok := x.names[key]; ok {
		return n, true
	}
	n, ok := x.oldNames[key]
	if ok {
		delete(x.oldNames, key)
		x.rememberNameLocked(key, n)
	}
	return n, ok
}

func (x *BuildIDIndex) rememberNameLocked(key locatedFrame, name string) {
	cost := len(name) + namedFrameOverhead
	if len(x.names) >= maxNamedFrames || x.nameBytes+cost > maxNamedFrameBytes {
		x.oldNames = x.names
		x.names = map[locatedFrame]string{}
		x.nameBytes = 0
	}
	x.names[key] = name
	x.nameBytes += cost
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
	return &indexedFile{
		id:       fid,
		name:     fileBaseName(path),
		segments: loadSegmentsOf(ef),
		openers:  []string{opener},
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

// processesInCgroup lists up to maxCgroupScanPIDs live processes in the
// cgroup, by pid, reading at most maxProcEntriesScanned /proc entries. /proc
// lists processes by pid, so those found are the cgroup's oldest, which are
// the ones that stay.
func processesInCgroup(cgroupID uint64) []uint32 {
	dir, err := procfs.Open(".")
	if err != nil {
		return nil
	}
	defer func() { _ = dir.Close() }()
	var out []uint32
	scanned := 0
	for scanned < maxProcEntriesScanned && len(out) < maxCgroupScanPIDs {
		names, err := dir.Readdirnames(1024)
		for _, name := range names {
			scanned++
			pid, perr := strconv.ParseUint(name, 10, 32)
			if perr != nil {
				continue
			}
			if id, ok := proccgroup.ID(uint32(pid)); ok && id == cgroupID {
				out = append(out, uint32(pid))
				if len(out) >= maxCgroupScanPIDs {
					break
				}
			}
		}
		if err != nil || len(names) == 0 {
			break
		}
	}
	slices.Sort(out)
	return out
}

package probes

import (
	"bytes"
	"debug/elf"
	"fmt"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"go.uber.org/zap"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/ebpf/safeelf"
	"github.com/gma1k/podtrace/internal/logger"
)

// maxCommentPrefix bounds how much of .comment is searched for the producer
// string. Linkers merge the per-object strings, so real sections are a few
// hundred bytes.
const maxCommentPrefix = 64 << 10

// elfIsRust reports whether an ELF was produced by rustc, detected via the
// ".comment" section.
func elfIsRust(f *elf.File) bool {
	data, err := safeelf.SectionPrefix(f.Section(".comment"), maxCommentPrefix)
	if err != nil {
		return false
	}
	return bytes.Contains(data, []byte("rustc"))
}

var (
	rustlsWriteSymbolPattern = []string{"rustls", "Writer", "5write"}
	rustlsReadSymbolPattern  = []string{"rustls", "Reader", "4read"}

	rustlsWriteVectoredSymbolPattern = []string{"rustls", "Writer", "14write_vectored"}

	rustlsFirstChunkSymbolPattern = []string{"rustls", "Reader", "16into_first_chunk"}
	rustlsConsumeSymbolPattern    = []string{"rustls", "Reader", "7consume"}
)

// rustlsReadEgressUnseen mirrors RUSTLS_READ_EGRESS_UNSEEN in bpf/rustls.c.
const rustlsReadEgressUnseen = 1

// rustlsSites are the functions of rustls' plaintext boundary in one binary.
type rustlsSites struct {
	writes, vectoredWrites, reads []uint64
	firstChunks, consumes         []uint64
}

func findRustlsSites(f *elf.File) rustlsSites {
	return rustlsSites{
		writes:         findSymbolsContaining(f, 1, rustlsWriteSymbolPattern...),
		vectoredWrites: findSymbolsContaining(f, 1, rustlsWriteVectoredSymbolPattern...),
		reads:          findSymbolsContaining(f, 1, rustlsReadSymbolPattern...),
		firstChunks:    findSymbolsContaining(f, 1, rustlsFirstChunkSymbolPattern...),
		consumes:       findSymbolsContaining(f, 1, rustlsConsumeSymbolPattern...),
	}
}

func (s rustlsSites) found() bool { return len(s.writes) > 0 || s.readable() }

// borrows reports whether the binary reads plaintext by borrowing it, which
// takes both functions to follow.
func (s rustlsSites) borrows() bool { return len(s.firstChunks) > 0 && len(s.consumes) > 0 }

func (s rustlsSites) readable() bool { return len(s.reads) > 0 || s.borrows() }

// rustSymbolSource locates functions in a Rust binary, from its own symbol
// table or, for a stripped binary, from its debug file.
type rustSymbolSource struct {
	target *elf.File
	pid    uint32
}

// offsets maps every resolved virtual address to its attach options.
func (s rustSymbolSource) offsets(vaddrs []uint64, fromDebugFile bool) []*link.UprobeOptions {
	var out []*link.UprobeOptions
	for _, vaddr := range vaddrs {
		off, ok := codeFileOffset(s.target, vaddr)
		if !ok {
			continue
		}
		if fromDebugFile {
			out = append(out, untrustedOffsetOptions(off, s.pid))
			continue
		}
		out = append(out, &link.UprobeOptions{Address: off})
	}
	return out
}

// AttachRustlsProbes attaches uprobes on rustls' plaintext boundary in a
// statically-linked Rust binary: <rustls::conn::Writer as io::Write>::write
// and ::write_vectored (outbound), and <rustls::conn::Reader as io::Read>::read
// or Reader::into_first_chunk with ::consume (inbound), capturing HTTP/1.x,
// HTTP/2 and gRPC L7 over rustls TLS before encryption / after decryption.
func AttachRustlsProbes(coll *ebpf.Collection, pid uint32) []link.Link {
	return attachRustlsProbes(coll, pid, false)
}

// attachRustlsProbes attaches the rustls uprobes for pid. With processScoped
// it attaches only those at offsets from a debug file, which cover pid alone,
// for another process of a binary whose probes are already attached.
func attachRustlsProbes(coll *ebpf.Collection, pid uint32, processScoped bool) (links []link.Link) {
	defer recoverParse("AttachRustlsProbes")
	if pid == 0 {
		return links
	}
	writeProg := coll.Programs["uprobe_rustls_write"]
	vectoredProg := coll.Programs["uprobe_rustls_write_vectored"]
	writeRetProg := coll.Programs["uretprobe_rustls_write"]
	readProg := coll.Programs["uprobe_rustls_read"]
	readRetProg := coll.Programs["uretprobe_rustls_read"]
	if writeProg == nil || writeRetProg == nil || readProg == nil || readRetProg == nil {
		return links
	}

	exe, err := openExecutable(filepath.Join(config.ProcBasePath, fmt.Sprintf("%d", pid), "exe"))
	if err != nil {
		return links
	}
	defer func() { _ = exe.Close() }()
	f, err := openELFCapped(exe.Path())
	if err != nil {
		return links
	}
	defer func() { _ = f.Close() }()
	if !elfIsRust(f.File) {
		return links
	}

	src := rustSymbolSource{target: f.File, pid: pid}
	sites := findRustlsSites(f.File)
	fromDebugFile := false
	if processScoped && sites.found() {
		return links
	}
	if !sites.found() {
		if dbg, from := openDebugInfo(f.File, pid); dbg != nil {
			defer func() { _ = dbg.Close() }()
			sites = findRustlsSites(dbg.File)
			fromDebugFile = true
			if sites.found() {
				logger.Debug("rustls symbols resolved via debug file",
					zap.Uint32("pid", pid), zap.String("source", from))
			}
		}
	}

	attachWrites := func(vaddrs []uint64, entryProg *ebpf.Program) bool {
		attached := false
		for _, opts := range src.offsets(vaddrs, fromDebugFile) {
			if entryProg == nil {
				break
			}
			entry, err := exe.Uprobe("", entryProg, opts)
			if err != nil {
				logger.Debug("rustls write uprobe not attached", zap.Uint32("pid", pid), zap.Error(err))
			} else if ret, err := exe.Uretprobe("", writeRetProg, opts); err != nil {
				_ = entry.Close()
				logger.Debug("rustls write uretprobe not attached", zap.Uint32("pid", pid), zap.Error(err))
			} else {
				links = append(links, entry, ret)
				attached = true
				logger.Debug("rustls write uprobes attached", zap.Uint32("pid", pid), zap.Uint64("offset", opts.Address))
			}
		}
		return attached
	}
	egressSeen := attachWrites(sites.writes, writeProg)
	if sites.readable() {
		egressSeen = attachWrites(sites.vectoredWrites, vectoredProg) && egressSeen
	}
	attachReads := func(vaddrs []uint64, entryProg, retProg *ebpf.Program) {
		for _, opts := range src.offsets(vaddrs, fromDebugFile) {
			if !egressSeen {
				opts.Cookie = rustlsReadEgressUnseen
			}
			if entryProg != nil {
				if l, err := exe.Uprobe("", entryProg, opts); err == nil {
					links = append(links, l)
				}
			}
			if retProg != nil {
				if l, err := exe.Uretprobe("", retProg, opts); err == nil {
					links = append(links, l)
				}
			}
			logger.Debug("rustls read uprobes attached", zap.Uint32("pid", pid), zap.Uint64("offset", opts.Address))
		}
	}
	attachReads(sites.reads, readProg, readRetProg)
	if sites.borrows() {
		attachReads(sites.firstChunks, coll.Programs["uprobe_rustls_first_chunk"], coll.Programs["uretprobe_rustls_first_chunk"])
		attachReads(sites.consumes, coll.Programs["uprobe_rustls_consume"], nil)
	}
	return links
}

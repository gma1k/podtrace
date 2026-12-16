package probes

import (
	"debug/dwarf"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"

	"github.com/gma1k/podtrace/internal/ebpf/safeelf"
	"github.com/gma1k/podtrace/internal/logger"
)

// grpcTransportPackage is the package that owns the hooked grpc-go receivers.
const grpcTransportPackage = "google.golang.org/grpc/internal/transport."

// grpcGoFieldOffsets mirrors struct grpc_go_field_offsets in bpf/maps.h: the
// offset of the per-connection *framer in each receiver the gRPC uprobes see.
// The writer goroutine (loopyWriter) and the reader goroutine
// (http2Server / http2Client) share that framer, so it pairs a request with
// its response on the same connection whichever OS thread each runs on.

type grpcGoFieldOffsets struct {
	LoopyFramer  uint32
	ServerFramer uint32
	ClientFramer uint32
	Flags        uint32
}

// grpcGoTrackFramer mirrors GRPC_GO_TRACK_FRAMER in bpf/maps.h.
const grpcGoTrackFramer = 1

// grpcGoFramerReads are the golang.org/x/net/http2 calls a gRPC reader
// goroutine makes on its connection's framer before it handles the frame:
// ReadFrameHeader in current grpc-go, ReadFrame before it.
var grpcGoFramerReads = []string{
	"golang.org/x/net/http2.(*Framer).ReadFrameHeader",
	"golang.org/x/net/http2.(*Framer).ReadFrame",
}

// grpcGoFramerWriteHeaders is the call loopyWriter.writeHeader makes on the
// connection's framer once it has encoded the header block.
const grpcGoFramerWriteHeaders = "golang.org/x/net/http2.(*Framer).WriteHeaders"

// grpcGoOffsetsFromDWARF reads the three framer offsets for the receiver
// types declared in pkg. All three must resolve to a pointer member.
func grpcGoOffsetsFromDWARF(d *safeelf.DWARFData, idx map[string]dwarf.Offset, pkg string) (grpcGoFieldOffsets, bool) {
	framer := func(typeName string) (uint32, bool) {
		st := structByName(d, idx, pkg+typeName)
		if st == nil {
			return 0, false
		}
		f := findMember(st, "framer")
		if f == nil || !f.HasType {
			return 0, false
		}
		if ent, _, ok := stripType(d, f.Type); !ok || ent.Tag != dwarf.TagPointerType {
			return 0, false
		}
		return memberOffset32(f.ByteOffset)
	}
	var off grpcGoFieldOffsets
	var ok bool
	if off.LoopyFramer, ok = framer("loopyWriter"); !ok {
		return grpcGoFieldOffsets{}, false
	}
	if off.ServerFramer, ok = framer("http2Server"); !ok {
		return grpcGoFieldOffsets{}, false
	}
	if off.ClientFramer, ok = framer("http2Client"); !ok {
		return grpcGoFieldOffsets{}, false
	}
	return off, true
}

// resolveGRPCGoFieldOffsets reads the framer offsets from the target binary's
// DWARF, or from a separate build-id debug-info file.
func resolveGRPCGoFieldOffsets(exePath string, pid uint32) (result grpcGoFieldOffsets, ok bool) {
	result, _, ok = grpcGoFieldOffsetsOf(exePath, pid)
	return result, ok
}

// grpcGoFieldOffsetsOf is resolveGRPCGoFieldOffsets that also reports
// whether the binary carries DWARF of its own.
func grpcGoFieldOffsetsOf(exePath string, pid uint32) (result grpcGoFieldOffsets, own, ok bool) {
	defer recoverParse("resolveGRPCGoFieldOffsets")
	d, closeFn, own, found := openLayoutDWARF(exePath, pid)
	if !found {
		return grpcGoFieldOffsets{}, own, false
	}
	defer closeFn()
	result, ok = grpcGoOffsetsFromDWARF(d, indexDWARFStructs(d), grpcTransportPackage)
	return result, own, ok
}

// grpcGoLayout builds the layout for the gRPC uprobe sites of exe from the
// framer offsets the binary's DWARF gave, or, without them, from whether the
// framer probes are attached so the BPF side can learn each connection's
// framer itself. With neither it pairs on the thread's last TCP 4-tuple.
func grpcGoLayout(coll *ebpf.Collection, exe *executable, pid uint32, off grpcGoFieldOffsets, own, ok, framerTracked bool) *siteLayout {
	m := layoutMapOf(coll, "grpc_go_offsets")
	switch {
	case m == nil:
		return layoutForSource(exe, own, pid)
	case ok:
		logger.Debug("Go gRPC: framer offsets resolved",
			zap.Uint32("pid", pid),
			zap.Bool("from_binary", own),
			zap.Uint32("loopy", off.LoopyFramer),
			zap.Uint32("server", off.ServerFramer),
			zap.Uint32("client", off.ClientFramer))
		return layoutForSource(exe, own, pid, layoutEntry{m: m, value: off})
	case framerTracked:
		logger.Debug("Go gRPC: no DWARF framer offsets, pairing follows each connection's http2.Framer",
			zap.Uint32("pid", pid))
		return layoutForSource(exe, own, pid, layoutEntry{m: m, value: grpcGoFieldOffsets{Flags: grpcGoTrackFramer}})
	default:
		logger.Debug("Go gRPC: no DWARF framer offsets, pairing falls back to the TCP tuple",
			zap.Uint32("pid", pid))
		return layoutForSource(exe, own, pid)
	}
}

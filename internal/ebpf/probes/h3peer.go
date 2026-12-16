package probes

import (
	"debug/dwarf"
	"debug/elf"
	"encoding/binary"
	"math"
	"strings"

	"github.com/gma1k/podtrace/internal/ebpf/safeelf"
)

// h3PeerStep / h3PeerPath / h3PeerPaths mirror the structs of the same name in
// bpf/events.h: a DWARF-resolved pointer walk from a hooked Go receiver to the
// quic connection's remote *net.UDPAddr.
type h3PeerStep struct {
	Off   uint32
	Iface uint8
	_     [3]uint8
}

const h3PeerMaxSteps = 6

type h3PeerPath struct {
	NSteps  uint8
	_       [3]uint8
	IPOff   uint32
	PortOff uint32
	Steps   [h3PeerMaxSteps]h3PeerStep
}

type h3PeerPaths struct {
	Client h3PeerPath
	Server h3PeerPath
}

const (
	h3ServerRootType = "github.com/quic-go/quic-go/http3.responseWriter"
	udpAddrType      = "net.UDPAddr"
)

// memberOffset32 validates a DWARF member offset and narrows it to the
// BPF-side u32, rejecting negative or implausibly large offsets rather than
// silently producing a wrong pointer-walk step.
func memberOffset32(off int64) (uint32, bool) {
	if off < 0 || off > maxStructFieldOffset {
		return 0, false
	}
	return uint32(off), true
}

// quicConnImplTypes are the concrete types behind quic-go's client connection
// when the hooked receiver holds it as an interface.
var quicConnImplTypes = []string{
	"github.com/quic-go/quic-go.Conn",
	"github.com/quic-go/quic-go.connection",
}

// sendConnImplTypes are the concrete types behind quic-go's internal sendConn
// interface.
var sendConnImplTypes = []string{"github.com/quic-go/quic-go.sconn"}

// resolveH3PeerPaths builds the client and server peer walks for a target
// binary.
func resolveH3PeerPaths(exePath string, pid uint32, clientRootType string) (h3PeerPaths, bool) {
	res := openH3Layouts(exePath, pid)
	defer res.close()
	return res.peerPaths(clientRootType)
}

// h3LayoutResolver resolves every HTTP/3 layout of one binary from a single
// read of its DWARF.
type h3LayoutResolver struct {
	exePath string
	own     bool
	d       *safeelf.DWARFData
	idx     map[string]dwarf.Offset
	closeFn func()

	serverDone bool
	server     h3PeerPath
	serverOK   bool
}

// openH3Layouts reads the binary's DWARF, if it has any readable within the
// caps. Close releases it.
func openH3Layouts(exePath string, pid uint32) *h3LayoutResolver {
	res := &h3LayoutResolver{exePath: exePath}
	d, closeFn, own, ok := openLayoutDWARF(exePath, pid)
	res.own = own
	if ok {
		res.d, res.closeFn = d, closeFn
	}
	return res
}

func (r *h3LayoutResolver) close() {
	if r.closeFn != nil {
		r.closeFn()
		r.closeFn = nil
	}
	r.d, r.idx = nil, nil
}

// fieldOffsets returns the net/http field offsets, from DWARF when the binary
// has it and otherwise for its Go version.
func (r *h3LayoutResolver) fieldOffsets() (h3FieldOffsets, string) {
	if r.d != nil {
		if off, ok := h3OffsetsFromData(r.d); ok {
			return off, "dwarf"
		}
	}
	return h3OffsetsForGoVersion(r.exePath)
}

// peerPaths builds the peer walks with the client one rooted at
// clientRootType, or none when it is empty.
func (r *h3LayoutResolver) peerPaths(clientRootType string) (paths h3PeerPaths, resolved bool) {
	defer recoverParse("h3PeerPaths")
	if r.d == nil {
		return h3PeerPaths{}, false
	}
	if r.idx == nil {
		r.idx = indexDWARFStructs(r.d)
	}
	if clientRootType != "" {
		clientPrefix := []string{"conn"}
		if strings.HasSuffix(clientRootType, ".SingleDestinationRoundTripper") {
			clientPrefix = []string{"Connection"}
		}
		if p, ok := buildH3PeerPath(r.d, r.idx, clientRootType, clientPrefix); ok {
			paths.Client = p
			resolved = true
		}
	}
	if !r.serverDone {
		r.server, r.serverOK = buildH3PeerPath(r.d, r.idx, h3ServerRootType, []string{"conn"})
		r.serverDone = true
	}
	if r.serverOK {
		paths.Server = r.server
		resolved = true
	}
	return paths, resolved
}

// openDWARF opens the binary's DWARF, falling back to a build-id /
// .gnu_debuglink debug file.
func openDWARF(exePath string, pid uint32) (data *safeelf.DWARFData, cleanup func(), ok bool) {
	data, cleanup, _, ok = openLayoutDWARF(exePath, pid)
	return data, cleanup, ok
}

// openLayoutDWARF opens the DWARF a binary's struct layouts are read from.
// own reports that the binary carries DWARF of its own.
func openLayoutDWARF(exePath string, pid uint32) (data *safeelf.DWARFData, cleanup func(), own, ok bool) {
	defer recoverParse("openDWARF")
	target, err := openELFCapped(exePath)
	if err != nil {
		return nil, nil, false, false
	}
	if hasOwnDWARF(target.File) {
		if d, err := safeelf.DWARF(target.File); err == nil {
			return d, func() { _ = target.Close() }, true, true
		}
		_ = target.Close()
		return nil, nil, true, false
	}
	if dbg, _ := openDebugInfo(target.File, pid); dbg != nil {
		if d, err := safeelf.DWARF(dbg.File); err == nil {
			return d, func() { _ = dbg.Close(); _ = target.Close() }, false, true
		}
		_ = dbg.Close()
	}
	_ = target.Close()
	return nil, nil, false, false
}

// hasOwnDWARF reports whether f carries the DWARF debug/dwarf reads types
// from.
func hasOwnDWARF(f *elf.File) bool {
	return f.Section(".debug_info") != nil || f.Section(".zdebug_info") != nil
}

// maxIndexedStructNameBytes bounds the struct names indexDWARFStructs keeps.
// The largest real Go binaries hold a few MiB of them.
const maxIndexedStructNameBytes = 32 << 20

// indexDWARFStructs maps struct type names to the DWARF offsets of their
// definitions. Declarations carry no members, so they are skipped in favour of
// the definition wherever it appears. It stops once the names it keeps reach
// maxIndexedStructNameBytes, leaving later structs unresolved.
func indexDWARFStructs(d *safeelf.DWARFData) map[string]dwarf.Offset {
	idx := make(map[string]dwarf.Offset)
	kept := 0
	r := d.Reader()
	for {
		ent, err := r.Next()
		if err != nil || ent == nil {
			break
		}
		if ent.Tag != dwarf.TagStructType {
			continue
		}
		if decl, _ := ent.Val(dwarf.AttrDeclaration).(bool); decl {
			continue
		}
		if name, _ := ent.Val(dwarf.AttrName).(string); name != "" {
			if _, seen := idx[name]; !seen {
				if kept += len(name); kept > maxIndexedStructNameBytes {
					break
				}
				idx[name] = ent.Offset
			}
		}
	}
	return idx
}

// dwarfStruct is one struct type read straight from DWARF: its name and its
// direct members, each member's type kept as an offset that is only followed
// when a caller asks.
type dwarfStruct struct {
	StructName string
	Field      []dwarfMember
}

type dwarfMember struct {
	Name       string
	ByteOffset int64
	Type       dwarf.Offset
	HasType    bool
}

// maxStructMembers bounds how many members readStruct keeps. Real Go structs
// have at most a few hundred.
const maxStructMembers = 1 << 14

// dwarfEntry reads the single entry at off.
func dwarfEntry(d *safeelf.DWARFData, off dwarf.Offset) *dwarf.Entry {
	r := d.Reader()
	r.Seek(off)
	ent, err := r.Next()
	if err != nil || ent == nil || ent.Offset != off {
		return nil
	}
	return ent
}

// maxDIEDepth bounds how deeply skipChildren descends below an entry.
const maxDIEDepth = 64

// skipChildren moves r past the children of the entry it just returned, as
// dwarf.Reader.SkipChildren does, but in a loop: SkipChildren recurses once
// per nesting level, so a hostile chain of nested entries overflows the
// agent's stack, which recover cannot catch. It fails past maxDIEDepth or at
// the end of the data.
func skipChildren(r *safeelf.DWARFReader) bool {
	for depth := 1; depth > 0; {
		ent, err := r.Next()
		if err != nil || ent == nil {
			return false
		}
		switch {
		case ent.Tag == 0:
			depth--
		case ent.Children:
			if depth++; depth > maxDIEDepth {
				return false
			}
		}
	}
	return true
}

// readStruct reads the struct definition at off and its direct members.
func readStruct(d *safeelf.DWARFData, off dwarf.Offset) *dwarfStruct {
	r := d.Reader()
	r.Seek(off)
	ent, err := r.Next()
	if err != nil || ent == nil || ent.Offset != off || ent.Tag != dwarf.TagStructType {
		return nil
	}
	st := &dwarfStruct{}
	st.StructName, _ = ent.Val(dwarf.AttrName).(string)
	if !ent.Children {
		return st
	}
	for {
		kid, err := r.Next()
		if err != nil || kid == nil {
			return nil
		}
		if kid.Tag == 0 {
			return st
		}
		if kid.Children && !skipChildren(r) {
			return nil
		}
		if kid.Tag != dwarf.TagMember {
			continue
		}
		if len(st.Field) >= maxStructMembers {
			return nil
		}
		m := dwarfMember{}
		m.Name, _ = kid.Val(dwarf.AttrName).(string)
		m.Type, m.HasType = kid.Val(dwarf.AttrType).(dwarf.Offset)
		offset, ok := memberLocation(kid)
		if !ok {
			return nil
		}
		m.ByteOffset = offset
		st.Field = append(st.Field, m)
	}
}

// dwOpPlusUconst is the location opcode older producers use for a member
// offset instead of a constant.
const dwOpPlusUconst = 0x23

// memberLocation decodes DW_AT_data_member_location the way debug/dwarf does:
// a constant, or a DW_OP_plus_uconst expression. A member without one is at
// offset 0.
func memberLocation(kid *dwarf.Entry) (int64, bool) {
	switch loc := kid.Val(dwarf.AttrDataMemberLoc).(type) {
	case int64:
		return loc, true
	case []byte:
		if len(loc) < 2 || loc[0] != dwOpPlusUconst {
			return 0, false
		}
		v, n := binary.Uvarint(loc[1:])
		if n <= 0 || v > math.MaxInt64 {
			return 0, false
		}
		return int64(v), true
	default:
		return 0, true
	}
}

func structByName(d *safeelf.DWARFData, idx map[string]dwarf.Offset, name string) *dwarfStruct {
	off, ok := idx[name]
	if !ok {
		return nil
	}
	return readStruct(d, off)
}

// buildH3PeerPath walks from a root receiver struct to net.UDPAddr. prefix is
// the member chain to reach the quic connection struct.
func buildH3PeerPath(d *safeelf.DWARFData, idx map[string]dwarf.Offset, rootType string,
	prefix []string) (h3PeerPath, bool) {
	root := structByName(d, idx, rootType)
	if root == nil {
		return h3PeerPath{}, false
	}
	if prefix == nil {
		prefix = []string{"conn"}
	}

	var steps []h3PeerStep
	cur := root
	for hop := 0; hop < 3 && cur != nil && !hasMember(d, cur, "conn", isGoInterfaceType); hop++ {
		name := "conn"
		if hop < len(prefix) {
			name = prefix[hop]
		}
		next, step, ok := followMember(d, idx, cur, name, quicConnImplTypes)
		if !ok {
			return h3PeerPath{}, false
		}
		steps = append(steps, step)
		cur = next
	}
	if cur == nil || !hasMember(d, cur, "conn", isGoInterfaceType) {
		return h3PeerPath{}, false
	}

	sconn, step, ok := followMember(d, idx, cur, "conn", sendConnImplTypes)
	if !ok {
		return h3PeerPath{}, false
	}
	steps = append(steps, step)

	udp := structByName(d, idx, udpAddrType)
	if udp == nil {
		return h3PeerPath{}, false
	}
	if f := findMember(sconn, "remoteAddrInfo"); f != nil && f.HasType {
		vOff, inner, ok := atomicPointerInfo(d, f.Type)
		if !ok {
			return h3PeerPath{}, false
		}
		fOff, ok := memberOffset32(f.ByteOffset)
		if !ok {
			return h3PeerPath{}, false
		}
		steps = append(steps, h3PeerStep{Off: fOff + vOff})
		rai := structByName(d, idx, inner)
		if rai == nil {
			return h3PeerPath{}, false
		}
		addr := findMember(rai, "addr")
		if addr == nil || !addr.HasType || !isGoInterfaceType(d, addr.Type) {
			return h3PeerPath{}, false
		}
		addrOff, ok := memberOffset32(addr.ByteOffset)
		if !ok {
			return h3PeerPath{}, false
		}
		steps = append(steps, h3PeerStep{Off: addrOff, Iface: 1})
	} else if f := findMember(sconn, "remoteAddr"); f != nil && f.HasType && isGoInterfaceType(d, f.Type) {
		fOff, ok := memberOffset32(f.ByteOffset)
		if !ok {
			return h3PeerPath{}, false
		}
		steps = append(steps, h3PeerStep{Off: fOff, Iface: 1})
	} else {
		return h3PeerPath{}, false
	}

	nsteps := len(steps)
	if nsteps <= 0 || nsteps > h3PeerMaxSteps {
		return h3PeerPath{}, false
	}
	ipField := findMember(udp, "IP")
	portField := findMember(udp, "Port")
	if ipField == nil || portField == nil {
		return h3PeerPath{}, false
	}
	ipOff, ok := memberOffset32(ipField.ByteOffset)
	if !ok {
		return h3PeerPath{}, false
	}
	portOff, ok := memberOffset32(portField.ByteOffset)
	if !ok {
		return h3PeerPath{}, false
	}

	var p h3PeerPath
	p.NSteps = uint8(nsteps)
	p.IPOff = ipOff
	p.PortOff = portOff
	copy(p.Steps[:], steps)
	return p, true
}

// followMember resolves one hop: a pointer member is followed to its target
// struct; an interface member is followed to the first implementing candidate
// present in the binary.
func followMember(d *safeelf.DWARFData, idx map[string]dwarf.Offset, st *dwarfStruct,
	name string, implCandidates []string) (*dwarfStruct, h3PeerStep, bool) {
	f := findMember(st, name)
	if f == nil || !f.HasType {
		return nil, h3PeerStep{}, false
	}
	off, ok := memberOffset32(f.ByteOffset)
	if !ok {
		return nil, h3PeerStep{}, false
	}
	if target, ok := pointerTarget(d, f.Type); ok {
		if ent, targetOff, ok := stripType(d, target); ok && ent.Tag == dwarf.TagStructType {
			if st := readStruct(d, targetOff); st != nil {
				return st, h3PeerStep{Off: off}, true
			}
		}
		return nil, h3PeerStep{}, false
	}
	if isGoInterfaceType(d, f.Type) {
		for _, cand := range implCandidates {
			if impl := structByName(d, idx, cand); impl != nil {
				return impl, h3PeerStep{Off: off, Iface: 1}, true
			}
		}
	}
	return nil, h3PeerStep{}, false
}

func findMember(st *dwarfStruct, name string) *dwarfMember {
	for i := range st.Field {
		if st.Field[i].Name == name {
			return &st.Field[i]
		}
	}
	return nil
}

func hasMember(d *safeelf.DWARFData, st *dwarfStruct, name string, typeCheck func(*safeelf.DWARFData, dwarf.Offset) bool) bool {
	f := findMember(st, name)
	return f != nil && (typeCheck == nil || (f.HasType && typeCheck(d, f.Type)))
}

// maxTypeWrappers bounds how many typedef and qualifier wrappers stripType
// peels, so a typedef that names itself, or a cycle of them, never spins.
const maxTypeWrappers = 16

// stripType follows typedef and qualifier wrappers from the type at off and
// returns the entry underneath and its offset, failing when they do not end
// within maxTypeWrappers.
func stripType(d *safeelf.DWARFData, off dwarf.Offset) (*dwarf.Entry, dwarf.Offset, bool) {
	for range maxTypeWrappers {
		ent := dwarfEntry(d, off)
		if ent == nil {
			return nil, 0, false
		}
		switch ent.Tag {
		case dwarf.TagTypedef, dwarf.TagConstType, dwarf.TagVolatileType, dwarf.TagRestrictType:
			next, ok := ent.Val(dwarf.AttrType).(dwarf.Offset)
			if !ok {
				return nil, 0, false
			}
			off = next
		default:
			return ent, off, true
		}
	}
	return nil, 0, false
}

// pointerTarget returns the offset of the type a pointer type at off points
// to.
func pointerTarget(d *safeelf.DWARFData, off dwarf.Offset) (dwarf.Offset, bool) {
	ent, _, ok := stripType(d, off)
	if !ok || ent.Tag != dwarf.TagPointerType {
		return 0, false
	}
	target, ok := ent.Val(dwarf.AttrType).(dwarf.Offset)
	return target, ok
}

// strippedStruct reads the struct under any wrappers of the type at off.
func strippedStruct(d *safeelf.DWARFData, off dwarf.Offset) *dwarfStruct {
	ent, structOff, ok := stripType(d, off)
	if !ok || ent.Tag != dwarf.TagStructType {
		return nil
	}
	return readStruct(d, structOff)
}

// isGoInterfaceType reports whether a member type is a Go interface (iface or
// eface): a 16-byte two-word struct whose second word is "data".
func isGoInterfaceType(d *safeelf.DWARFData, off dwarf.Offset) bool {
	st := strippedStruct(d, off)
	if st == nil || len(st.Field) != 2 {
		return false
	}
	return st.Field[1].Name == "data" &&
		(st.Field[0].Name == "tab" || st.Field[0].Name == "_type")
}

// atomicPointerInfo returns the offset of the pointer word inside a
// sync/atomic.Pointer[T] member and T's type name.
func atomicPointerInfo(d *safeelf.DWARFData, off dwarf.Offset) (uint32, string, bool) {
	st := strippedStruct(d, off)
	if st == nil || !strings.HasPrefix(st.StructName, "sync/atomic.Pointer[") ||
		!strings.HasSuffix(st.StructName, "]") {
		return 0, "", false
	}
	inner := st.StructName[len("sync/atomic.Pointer[") : len(st.StructName)-1]
	for _, f := range st.Field {
		if f.Name == "v" {
			if off, ok := memberOffset32(f.ByteOffset); ok {
				return off, inner, true
			}
			return 0, "", false
		}
	}
	return 0, "", false
}

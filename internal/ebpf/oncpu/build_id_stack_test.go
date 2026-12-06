package oncpu

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/cilium/ebpf"
)

func buildIDRecord(status uint32, id byte, address uint64) []byte {
	rec := make([]byte, buildIDFrameSize)
	binary.NativeEndian.PutUint32(rec[buildIDStatusOffset:], status)
	for i := buildIDOffset; i < buildIDAddressOffset; i++ {
		rec[i] = id
	}
	binary.NativeEndian.PutUint64(rec[buildIDAddressOffset:], address)
	return rec
}

func buildIDValue(records ...[]byte) []byte {
	raw := make([]byte, BuildIDStackValueSize)
	for i, r := range records {
		copy(raw[i*buildIDFrameSize:], r)
	}
	return raw
}

func TestABuildIDStackKeepsEachFramesFileAndOffset(t *testing.T) {
	frames := decodeBuildIDStack(buildIDValue(
		buildIDRecord(buildIDStatusValid, 0xaa, 0x8f687),
		buildIDRecord(buildIDStatusIP, 0, 0x7f0000001234),
		buildIDRecord(buildIDStatusValid, 0xbb, 0x9f89a),
	))
	if len(frames) != 3 {
		t.Fatalf("decoded %d frames, want 3", len(frames))
	}
	if !frames[0].HasBuildID || frames[0].BuildID[0] != 0xaa || frames[0].BuildID[BuildIDSize-1] != 0xaa || frames[0].Address != 0x8f687 {
		t.Errorf("frame 0 = %+v", frames[0])
	}
	if frames[1].HasBuildID || frames[1].Address != 0x7f0000001234 || frames[1].BuildID != ([BuildIDSize]byte{}) {
		t.Errorf("frame 1 = %+v, want the raw address the kernel fell back to", frames[1])
	}
	if !frames[2].HasBuildID || frames[2].BuildID[0] != 0xbb {
		t.Errorf("frame 2 = %+v", frames[2])
	}
}

func TestABuildIDStackEndsAtItsFirstEmptyFrame(t *testing.T) {
	frames := decodeBuildIDStack(buildIDValue(
		buildIDRecord(buildIDStatusValid, 1, 0x10),
		buildIDRecord(buildIDStatusEmpty, 0, 0),
		buildIDRecord(buildIDStatusValid, 2, 0x20),
	))
	if len(frames) != 1 {
		t.Errorf("decoded %d frames, want the one before the empty frame", len(frames))
	}
	if got := decodeBuildIDStack(buildIDValue(buildIDRecord(buildIDStatusIP, 0, 0))); len(got) != 0 {
		t.Errorf("a zero address decoded as %+v", got)
	}
	if got := decodeBuildIDStack(buildIDValue(buildIDRecord(7, 1, 0x10))); len(got) != 0 {
		t.Errorf("an unknown status decoded as %+v", got)
	}
	if got := decodeBuildIDStack(buildIDRecord(buildIDStatusValid, 1, 0x10)[:buildIDFrameSize-1]); len(got) != 0 {
		t.Errorf("a partial record decoded as %+v", got)
	}
}

func TestAFrameAtAnImpossibleOffsetCutsTheStackThere(t *testing.T) {
	frames := decodeBuildIDStack(buildIDValue(
		buildIDRecord(buildIDStatusValid, 1, 0x8f687),
		buildIDRecord(buildIDStatusValid, 2, 0xffffa9b2311e7000),
		buildIDRecord(buildIDStatusValid, 3, 0x100),
	))
	if len(frames) != 1 || frames[0].Address != 0x8f687 {
		t.Errorf("frames = %+v, want only the frame below the lost one", frames)
	}
	if got := decodeBuildIDStack(buildIDValue(buildIDRecord(buildIDStatusValid, 1, maxFileOffset-1))); len(got) != 1 {
		t.Errorf("an offset just inside the bound was cut")
	}
}

func TestADrainOfABuildIDStackMapCarriesFrames(t *testing.T) {
	f := &fakeMaps{
		counts: []Key{{CgroupID: 7, PID: 10, StackID: 1}, {CgroupID: 7, PID: 11, StackID: 2}},
		values: []uint64{4, 2},
		lost:   map[uint32][]uint64{LostStack: {0}, LostFull: {0}},
	}
	io := f.io()
	frames := map[uint32][]Frame{1: {{HasBuildID: true, Address: 0x10}}}
	io.lookupFrames = func(id uint32) ([]Frame, error) {
		fs, ok := frames[id]
		if !ok {
			return nil, ebpf.ErrKeyNotExist
		}
		return fs, nil
	}
	io.lookupStack = func(uint32, *[stackDepth]uint64) error {
		t.Error("a build-ID drain read the stack as addresses")
		return errors.New("unexpected")
	}

	d, err := drain(io, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Samples) != 1 || d.Samples[0].Stack != nil || len(d.Samples[0].Frames) != 1 || d.Samples[0].Count != 4 {
		t.Fatalf("samples = %+v, want stack 1 as frames", d.Samples)
	}
	if d.Unresolved != 2 {
		t.Errorf("unresolved = %d, want the 2 samples of the stack the map no longer holds", d.Unresolved)
	}
}

func TestAnOrphanedCountOfABuildIDStackIsFoundToo(t *testing.T) {
	f := &fakeMaps{
		counts: []Key{{CgroupID: 7, PID: 10, StackID: 1}},
		values: []uint64{1},
		raced:  []countRow{{key: Key{CgroupID: 7, PID: 10, StackID: 1}, count: 3}},
		lost:   map[uint32][]uint64{LostStack: {0}, LostFull: {0}},
	}
	io := f.io()
	held := true
	io.lookupFrames = func(uint32) ([]Frame, error) {
		if !held {
			return nil, ebpf.ErrKeyNotExist
		}
		return []Frame{{HasBuildID: true, Address: 0x10}}, nil
	}
	io.deleteStack = func(uint32) error { held = false; return nil }

	d, err := drain(io, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.Unresolved != 3 {
		t.Errorf("unresolved = %d, want the 3 samples counted against the deleted stack", d.Unresolved)
	}
}

func TestOnlyAStackMapCreatedForBuildIDsIsReadAsOne(t *testing.T) {
	if StacksRecordBuildIDs(nil) {
		t.Error("a missing map records build IDs")
	}
}

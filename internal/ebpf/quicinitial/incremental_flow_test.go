package quicinitial

import "testing"

func TestFlowDecryptsEachPacketOnceAsItArrives(t *testing.T) {
	pkt1, pkt2 := splitClientHelloPackets(t)
	var f Flow
	if _, err := f.Add(pkt1); err == nil {
		t.Fatal("the first half of a split ClientHello must not parse yet")
	}
	if len(f.plains) != 1 {
		t.Fatalf("%d plaintexts after one packet", len(f.plains))
	}
	info, err := f.Add(pkt2)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if len(f.plains) != 2 {
		t.Fatalf("%d plaintexts after two packets, want each packet decrypted once", len(f.plains))
	}
	want, err := ExtractPackets([][]byte{pkt1, pkt2})
	if err != nil || info.SNI != want.SNI || info.Version != want.Version {
		t.Fatalf("incremental %+v, batch %+v (%v)", info, want, err)
	}
}

func TestFlowLeavesOutAnotherConnectionsPacket(t *testing.T) {
	pkt1, _ := splitClientHelloPackets(t)
	other := append([]byte(nil), pkt1...)
	other[6] ^= 0xff
	var f Flow
	_, _ = f.Add(pkt1)
	_, _ = f.Add(other)
	if len(f.plains) != 1 {
		t.Fatalf("%d plaintexts, want the other connection's packet left out", len(f.plains))
	}
}

func TestFlowConnectionIDIsItsOwnCopy(t *testing.T) {
	pkt1, _ := splitClientHelloPackets(t)
	var f Flow
	_, _ = f.Add(pkt1)
	want := string(f.connection)
	pkt1[6] ^= 0xff
	if string(f.connection) != want {
		t.Fatal("the flow must not alias the packet buffer")
	}
}

func splitClientHelloPackets(t *testing.T) ([]byte, []byte) {
	t.Helper()
	hs := buildClientHello("split.example.org", []string{"h3"})
	dcid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	cut := len(hs) - 12
	return buildClientInitialChunk(t, dcid, hs, 0, cut), buildClientInitialChunk(t, dcid, hs, cut, len(hs)-cut)
}

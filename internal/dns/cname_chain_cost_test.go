package dns

import (
	"encoding/binary"
	"testing"
)

func reverseCNAMEChain(links int) []byte {
	b := make([]byte, headerLen)
	binary.BigEndian.PutUint16(b[2:], 0x8180)
	binary.BigEndian.PutUint16(b[4:], 1)
	binary.BigEndian.PutUint16(b[6:], uint16(links+1))
	for i := 0; i < 126; i++ {
		b = append(b, 1, 'A')
	}
	b = append(b, 0, 0, TypeA, 0, 1)
	for k := links - 1; k >= 0; k-- {
		owner, target := headerLen+2*k, headerLen+2*(k+1)
		b = append(b, 0xc0|byte(owner>>8), byte(owner), 0, TypeCNAME, 0, 1, 0, 0, 0, 1, 0, 2)
		b = append(b, 0xc0|byte(target>>8), byte(target))
	}
	last := headerLen + 2*links
	b = append(b, 0xc0|byte(last>>8), byte(last), 0, TypeA, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 7)
	return b
}

func chainRecord(links int) Record {
	r := Record{Msg: Parse(reverseCNAMEChain(links))}
	r.QueryName = r.Msg.QName[:boundQueryNameMaxLen]
	return r
}

func TestAReverseOrderedCNAMEChainIsFollowedToItsAddress(t *testing.T) {
	r := chainRecord(16)
	if n := len(r.Answers()); n != 17 {
		t.Fatalf("answers = %d, want the whole chain and its address", n)
	}
	if ips := r.ResolvedIPs(); len(ips) != 1 || ips[0] != "192.0.2.7" {
		t.Fatalf("ips = %v", ips)
	}
}

func TestFollowingACNAMEChainCostsLinearWork(t *testing.T) {
	allocations := func(links int) float64 {
		r := chainRecord(links)
		return testing.AllocsPerRun(20, func() { r.Answers() })
	}
	short, long := allocations(4), allocations(64)
	if ratio := long / short; ratio > 32 {
		t.Fatalf("16x the chain took %.1fx the allocations (%.0f, %.0f), want linear growth", ratio, short, long)
	}
}

func TestFoldNameLowerCasesOnlyASCIILetters(t *testing.T) {
	for in, want := range map[string]string{
		"":              "",
		"api.example":   "api.example",
		"API.Example":   "api.example",
		"a\xc3\x89b.Z":  "a\xc3\x89b.z",
		"\xff\xfeQ.org": "\xff\xfeq.org",
	} {
		if got := foldName(in); got != want {
			t.Errorf("foldName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolvedIPsOfAnswersAreUniqueInFirstSeenOrder(t *testing.T) {
	got := ResolvedIPs([]Answer{
		{Type: TypeA, IP: "192.0.2.2"}, {Type: TypeCNAME, CNAME: "x"}, {Type: TypeA, IP: "192.0.2.1"}, {Type: TypeA, IP: "192.0.2.2"},
	})
	if len(got) != 2 || got[0] != "192.0.2.2" || got[1] != "192.0.2.1" {
		t.Fatalf("got %v", got)
	}
}
